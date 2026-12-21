"""Load and validate one complete, immutable policy drop-in directory."""

import hashlib
import ipaddress
import re
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .plugins import PLUGINS
from .policy_facts import FIELDS, LABEL, UID

Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,62}$")]
Values = Annotated[list[str], Field(min_length=1)]

PATH = re.compile(r"/[A-Za-z0-9._/-]*")
VALUE = re.compile(r"[A-Za-z0-9._ -]{1,256}")
SHA256 = re.compile(r"[0-9a-f]{64}")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Rule(Strict):
    id: Name
    effect: Literal["permit", "forbid"]
    public: bool = False
    path: str | None = None
    source_ip: Values | None = None
    match: dict[str, Values] = Field(default_factory=dict)

    @model_validator(mode="after")
    def check(self):
        if "path" in self.model_fields_set and self.path is None:
            raise ValueError("path must not be null")
        if "source_ip" in self.model_fields_set and self.source_ip is None:
            raise ValueError("source_ip must not be null")
        if self.public:
            if (
                not self.path
                or "match" in self.model_fields_set
                or self.effect != "permit"
            ):
                raise ValueError("public requires an exact path and no selectors")
        elif self.effect == "permit":
            if not self.match:
                raise ValueError("authenticated permit requires selectors")
        elif not self.match and not self.source_ip:
            raise ValueError("forbid requires selectors or source_ip")
        if self.path is not None and not PATH.fullmatch(self.path):
            raise ValueError("invalid raw path")
        if self.source_ip is not None:
            for entry in self.source_ip:
                try:
                    network = ipaddress.ip_network(entry, strict=True)
                except ValueError as exc:
                    raise ValueError("invalid source_ip entry") from exc
                if getattr(network.network_address, "scope_id", None) is not None:
                    raise ValueError("invalid source_ip entry")
        if "device" in self.match and not {"uid", "group"}.intersection(self.match):
            raise ValueError("device requires owner")
        for key, items in self.match.items():
            if key not in FIELDS:
                raise ValueError("unknown selector")
            for value in items:
                if not VALUE.fullmatch(value) or value != value.strip():
                    raise ValueError("invalid selector value")
                if key == "sha256" and not SHA256.fullmatch(value):
                    raise ValueError("invalid SHA-256")
                if key == "device" and not LABEL.fullmatch(value):
                    raise ValueError("invalid device")
                if key == "uid" and not UID.fullmatch(value):
                    raise ValueError("invalid uid")
        return self


def valid_host(host: str) -> bool:
    return len(host) <= 253 and all(LABEL.fullmatch(s) for s in host.split("."))


class Host(Strict):
    """One protected hostname: stored once, used for lookup and as the
    Cedar `Host` resource ID."""

    plugin: str = "passthrough"
    rules: list[Rule]

    @model_validator(mode="after")
    def validate_plugin(self):
        plugin = PLUGINS.get(self.plugin)
        if plugin is None:
            raise ValueError("unknown plugin")
        if plugin.requires_certificate and any(rule.public for rule in self.rules):
            raise ValueError("plugin requires a verified certificate")
        return self


class Document(Strict):
    version: int = Field(ge=1, le=1)
    groups: dict[Name, Values] = Field(default_factory=dict)
    # Keys are canonical lowercase DNS hostnames, validated by read_bundle.
    hosts: dict[str, Host] = Field(default_factory=dict)


class Loader(yaml.SafeLoader):
    """SafeLoader that also forbids aliases, merges and duplicate keys."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("aliases disabled")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key, _ in node.value:
            if key.tag != "tag:yaml.org,2002:str":
                raise ValueError("non-string key")
            if key.value in seen:
                raise ValueError(f"duplicate key at line {key.start_mark.line + 1}")
            seen.add(key.value)
        return super().construct_mapping(node, deep)


def _schema_detail(exc: ValidationError) -> str:
    parts = []
    for err in exc.errors(
        include_url=False, include_input=False, include_context=False
    )[:3]:
        loc = ".".join(str(part) for part in err["loc"]) or "document"
        parts.append(f"{loc}: {err['msg']}")
    return "; ".join(parts)


def _parse(raw: bytes, name: str) -> Document:
    try:
        data = yaml.load(raw, Loader=Loader)
    except yaml.MarkedYAMLError as exc:
        where = f" at line {exc.problem_mark.line + 1}" if exc.problem_mark else ""
        raise ValueError(
            f"invalid policy file {name}{where}: {exc.problem or 'parse error'}"
        ) from None
    except yaml.YAMLError as exc:
        raise ValueError(
            f"invalid policy file {name}: unsupported YAML: {type(exc).__name__}"
        ) from None
    except ValueError as exc:
        raise ValueError(f"invalid policy file {name}: {exc}") from None
    try:
        return Document.model_validate(data)
    except ValidationError as exc:
        raise ValueError(f"invalid policy file {name}: {_schema_detail(exc)}") from None


def read_bundle(root: Path) -> tuple[Document, str]:
    """Read the whole directory as one configuration.

    Resolves the projected ``..data`` generation once when present, reads
    visible ``.yaml``/``.yml`` files in filename order and returns the merged
    snapshot plus a digest of sorted filenames and file contents. Read failures
    and invalid policies abort the entire load.
    """
    data = root / "..data"
    base = data.resolve(strict=True) if data.is_symlink() else root
    merged = Document(version=1)
    digest = hashlib.sha256()
    for file in sorted(base.iterdir()):
        if file.name.startswith("."):
            continue
        if file.suffix not in {".yaml", ".yml"} or not file.is_file():
            raise ValueError(f"unexpected entry {file.name}")
        raw = file.read_bytes()
        digest.update(file.name.encode() + b"\0" + hashlib.sha256(raw).digest())
        doc = _parse(raw, file.name)
        if not doc.groups and not doc.hosts:
            raise ValueError(f"empty policy file {file.name}")
        for target, source in [
            (merged.groups, doc.groups),
            (merged.hosts, doc.hosts),
        ]:
            if target.keys() & source.keys():
                raise ValueError(f"duplicate definition in {file.name}")
            target.update(source)
    if not merged.hosts:
        raise ValueError("no hosts")
    if any(not UID.fullmatch(u) for users in merged.groups.values() for u in users):
        raise ValueError("invalid group member")
    ids = set()
    for host, entry in merged.hosts.items():
        # Duplicate host keys are impossible here: the loader rejects duplicate
        # YAML keys within one file and the merge above rejects cross-file
        # repeats, so only the canonical hostname shape needs checking.
        if not valid_host(host):
            raise ValueError("invalid host")
        for rule in entry.rules:
            if rule.id in ids:
                raise ValueError(f"duplicate rule id {rule.id}")
            if set(rule.match.get("group", [])) - merged.groups.keys():
                raise ValueError(f"unknown group in {rule.id}")
            ids.add(rule.id)
    return merged, digest.hexdigest()
