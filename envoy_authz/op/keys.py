"""RSA signing key for the OP (ported from python-client-idp/app/keys.py).

Loaded or generated on first use; persisted to disk so the JWKS / kid are
stable across restarts (Vikunja caches the discovered JWKS).
"""

import errno
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from joserfc.jwk import KeySet, RSAKey

# Populated by init_op (Task 5) at startup. Grants/routes read these globals.
key_set = None  # joserfc KeySet
kid: str = ""


def set_key(jwk):
    """Bind the loaded/generated RSA key as the OP signing key."""
    global key_set, kid
    key_set = KeySet([jwk])
    kid = jwk.kid


def public_jwks_dict() -> dict:
    """The public JWKS (no private material) for the /.well-known JWKS endpoint."""
    params = key_set.keys[0].as_dict()
    entry = {k: params[k] for k in ("kty", "n", "e", "kid")}
    entry.update({"alg": "RS256", "use": "sig"})
    return {"keys": [entry]}


def load_or_create_key(path: str) -> RSAKey:
    """Load an RSA key from `path`, or generate a 2048-bit key and persist it.

    The key is unencrypted at rest, so it is created 0600 in a 0700 directory
    and an existing key with looser bits is tightened on load. Anyone who can
    read it can mint an RS256 id_token for any `sub`.
    """
    if os.path.exists(path):
        _restrict(path)
        with open(path, "rb") as handle:
            private_key = serialization.load_pem_private_key(
                handle.read(), password=None
            )
    else:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        # Create with the mode already set, so the key is never briefly
        # world-readable between open() and chmod().
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem)
    jwk = RSAKey.import_key(private_key)
    jwk.ensure_kid()  # RFC 7638 JWK thumbprint
    return jwk


def _restrict(path: str) -> None:
    """Tighten an existing key file to 0600 if it is group/world readable.

    On Kubernetes the key may be mounted read-only from a Secret with mode
    0440 (group-readable, no world bits, no group-write) plus fsGroup, which
    is acceptable: tightening is attempted but a chmod failure (EROFS/EPERM/
    EACCES) on such a mode is tolerated. A key that is world-readable or
    group-writable must be tightened; if that chmod fails, the error
    propagates so startup fails loudly instead of running with a loose key.
    """
    mode = os.stat(path).st_mode & 0o777
    if not (mode & 0o007 or mode & 0o020):
        # No world bits and no group-write (e.g. 0440 or 0640): acceptable.
        # Best-effort tighten to 0600, tolerating a read-only mount.
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            if exc.errno not in (errno.EROFS, errno.EPERM, errno.EACCES):
                raise
        return
    # World-readable or group-writable: tightening is mandatory.
    os.chmod(path, 0o600)
