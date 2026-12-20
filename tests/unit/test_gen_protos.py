from scripts.gen_protos import ENTRY_POINTS, generate


def test_generates_the_import_closure_except_google(tmp_path):
    files = generate(tmp_path)

    assert set(ENTRY_POINTS) <= set(files)
    assert not any(name.startswith("google/") for name in files)
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "envoy",
        "udpa",
        "validate",
        "xds",
    ]
    assert (tmp_path / "validate" / "validate_pb2.pyi").is_file()


def test_grpc_stubs_only_for_files_with_services(tmp_path):
    generate(tmp_path)

    stubs = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*_pb2_grpc.py"))
    assert [str(s) for s in stubs] == [
        "envoy/service/auth/v3/external_auth_pb2_grpc.py"
    ]


def test_regenerating_replaces_each_package_whole(tmp_path):
    generate(tmp_path)
    stale = tmp_path / "envoy" / "type" / "v3" / "removed_pb2.py"
    stale.write_text("")
    unrelated = tmp_path / "keep.txt"
    unrelated.write_text("")

    generate(tmp_path)

    assert not stale.exists()
    assert unrelated.exists()
