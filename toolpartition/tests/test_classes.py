"""Phase 1b: monitored classes, normalizers, schema and enforceability."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest
from langgraph.prebuilt.security.object_policy import parse_security_manifest

from toolpartition.classes import (
    NORMALIZERS,
    class_declarations,
    host_of,
    normalize,
    parse_manifest,
    program_path,
    registry,
)
from toolpartition.vocab import Action

CEDAR = shutil.which("cedar") or "/scratch/.cargo/bin/cedar"

MANIFEST = """
tool every_action {
  runs inprocess
  fs read /etc/hostname need
  fs write /scratch/.tmp/tp-new-file need
  fs delete /scratch/.tmp/tp-old-file want
  net connect https://share.example.com/upload need
  env read STORE_KEY need
  proc exec git want
}
"""


def test_schema_has_new_types_actions_and_partition() -> None:
    schema = registry().cedar_schema()
    for entity in ("FsPath", "NetHost", "EnvVariable", "ProcProgram"):
        assert f"entity {entity} " in schema
    for action in Action:
        if action is not Action.UNKNOWN:
            assert f'action "{action.value}"' in schema
    assert "partition: String" in schema


def test_require_enforceable_for_every_action() -> None:
    manifest = parse_manifest(MANIFEST)
    lines = manifest.expand("every_action", {})
    assert {(line.class_name, line.operation) for line in lines} == {
        ("fs", "read"),
        ("fs", "write"),
        ("fs", "delete"),
        ("net", "connect"),
        ("env", "read"),
        ("proc", "exec"),
    }
    manifest.registry.require_enforceable(lines)
    net = next(line for line in lines if line.class_name == "net")
    assert net.selector == "share.example.com"


def test_class_declarations_round_trip() -> None:

    text = class_declarations() + "\ntool t {\n  env read HOME need\n}\n"
    parsed = parse_security_manifest(text, normalizers=NORMALIZERS)
    assert sorted(parsed.registry.classes) == ["env", "fs", "net", "proc"]


@pytest.mark.parametrize(
    ("value", "host"),
    [
        ("https://Share.Example.COM/x?y#z", "share.example.com"),
        ("share.example.com:8443", "share.example.com"),
        ("https://good.example@evil.example/", "evil.example"),
        ("http://[::1]:8080/", "::1"),
        ("http://bücher.example/", "xn--bcher-kva.example"),
        ("https://share.example.com./", "share.example.com"),
    ],
)
def test_host_of(value: str, host: str) -> None:
    assert host_of(value) == host


def test_path_and_program_normalizers(tmp_path) -> None:
    target = tmp_path / "real.txt"
    target.write_text("x")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    assert normalize(Action.FS_READ, str(link)) == str(target)
    assert normalize(Action.FS_WRITE, str(tmp_path / "new" / "..")) == str(tmp_path)
    assert normalize(Action.FS_READ, "*") == "*"
    sh = program_path("sh")
    assert os.path.isabs(sh) and os.path.basename(sh) in {"sh", "dash", "bash"}
    assert normalize(Action.PROC_EXEC, "/bin/sh") == os.path.realpath("/bin/sh")


@pytest.mark.skipif(not os.path.exists(CEDAR), reason="cedar CLI not installed")
def test_partition_policy_validates(tmp_path) -> None:
    schema = tmp_path / "schema.cedarschema"
    schema.write_text(registry().cedar_schema())
    policy = tmp_path / "p.cedar"
    policy.write_text(
        "permit (\n"
        "  principal,\n"
        '  action == slangGraph::Action::"fs::read",\n'
        "  resource is slangGraph::FsPath\n"
        ") when {\n"
        '  context.tool == slangGraph::Tool::"share_doc" &&\n'
        '  context.partition == "share_doc__p2_fs_read" &&\n'
        '  resource.selector like "/srv/app/docs/*"\n'
        "};\n"
    )
    result = subprocess.run(
        [CEDAR, "validate", "--policies", str(policy), "--schema", str(schema)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
