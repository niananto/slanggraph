"""Phase 1: vocabulary, data model and naming helpers."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from toolpartition.vocab import (
    Action,
    Partition,
    ResourceAccess,
    ResourcePattern,
    cedar_like,
    parameter_name,
    partition_id,
    partition_suffix,
    split_parameter_name,
)

TOKEN = ResourcePattern.of("path", "/home/u/.config/app/token")
DOCS = ResourcePattern.of("path", "/srv/app/docs/@{arg__name}")
SHARE = ResourcePattern.of("host", "share.example.com")


def access(
    line: int, action: Action, pattern: ResourcePattern | None
) -> ResourceAccess:
    return ResourceAccess(
        site=f"share_doc.py:{line}:4",
        function="share_doc",
        action=action,
        pattern=pattern,
        source="table",
        inputs_used=pattern.parameters if pattern is not None else (),
    )


# Action


@pytest.mark.parametrize(
    ("action", "class_name", "operation", "kind", "suffix"),
    [
        (Action.FS_READ, "fs", "read", "path", "fs_read"),
        (Action.FS_WRITE, "fs", "write", "path", "fs_write"),
        (Action.FS_DELETE, "fs", "delete", "path", "fs_delete"),
        (Action.NET_CONNECT, "net", "connect", "host", "net_connect"),
        (Action.ENV_READ, "env", "read", "variable", "env_read"),
        (Action.PROC_EXEC, "proc", "exec", "program", "proc_exec"),
        (Action.UNKNOWN, None, None, None, "unknown"),
    ],
)
def test_action_parts(action, class_name, operation, kind, suffix) -> None:
    assert action.class_name == class_name
    assert action.operation == operation
    assert action.kind == kind
    assert action.suffix == suffix


def test_action_values_are_cedar_ids() -> None:
    # The engine's own fs class uses these ids (object_policy.py:139, :1247).
    assert Action("fs::read") is Action.FS_READ
    assert Action("fs::write") is Action.FS_WRITE
    for action in Action:
        if action is not Action.UNKNOWN:
            assert action.value == f"{action.class_name}::{action.operation}"


# ResourcePattern


def test_pattern_is_frozen_and_hashable() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        DOCS.manifest = "*"
    same = ResourcePattern(
        "path", "/srv/app/docs/@{arg__name}", "/srv/app/docs/*", True
    )
    assert len({DOCS, same}) == 1


def test_pattern_spellings() -> None:
    assert DOCS.cedar_like == "/srv/app/docs/*"
    assert DOCS.arg_bound and DOCS.parameters == ("arg__name",)
    assert not TOKEN.arg_bound and TOKEN.cedar_like == TOKEN.manifest
    derived = ResourcePattern.of("host", "@{p1__url}")
    assert derived.cedar_like == "*" and not derived.arg_bound
    assert cedar_like("@{arg__a}@{arg__b}/x") == "*/x"
    assert ResourcePattern.of("path", "*").unnamed


@pytest.mark.parametrize(
    ("manifest", "like"),
    [
        ("https://Share.Example.com/upload/@{arg__p}", "share.example.com"),
        ("http://share.example.com:8080/x", "share.example.com"),
        ("@{arg__url}", "*"),
        ("https://@{arg__sub}.example.com/x", "*.example.com"),
        ("https://user@files.example.com/", "files.example.com"),
        ("https://@{arg__u}@files.example.com/", "files.example.com"),
        ("https://files.example.com@@{arg__h}/", "*"),
        ("share.example.com", "share.example.com"),
        ("*", "*"),
    ],
)
def test_host_cedar_like(manifest: str, like: str) -> None:
    assert ResourcePattern.of("host", manifest).cedar_like == like


@pytest.mark.parametrize(
    ("kind", "manifest", "like", "arg_bound", "error"),
    [
        ("env", "API_KEY", "API_KEY", False, ValueError),  # D5 uses variable
        ("exe", "/usr/bin/git", "/usr/bin/git", False, ValueError),
        ("path", "", "", False, ValueError),
        ("path", "/a", "/a", "yes", TypeError),
        ("path", "/a/@{arg__n}", "/a/@{arg__n}", True, ValueError),  # like
        ("path", "/a/@{name}", "/a/*", True, ValueError),  # not a parameter
        ("path", "/a/@{arg__n", "/a/@{arg__n", True, ValueError),
        ("path", "/a b", "/a b", False, ValueError),
    ],
)
def test_pattern_rejects(kind, manifest, like, arg_bound, error) -> None:
    with pytest.raises(error):
        ResourcePattern(kind, manifest, like, arg_bound)


# ResourceAccess


def test_access_accepts_matching_kind() -> None:
    item = access(3, Action.FS_READ, DOCS)
    assert item.grant == (Action.FS_READ, DOCS)
    assert item.inputs_used == ("arg__name",)
    assert item.line == 3


def test_unknown_access_has_no_pattern() -> None:
    item = access(9, Action.UNKNOWN, None)
    assert item.grant == (Action.UNKNOWN, None)
    with pytest.raises(ValueError, match="names no resource"):
        access(9, Action.UNKNOWN, DOCS)


@pytest.mark.parametrize(
    "changes",
    [
        {"site": "share_doc.py:12"},
        {"site": "share_doc.py:0:1"},
        {"function": ""},
        {"source": "guess"},
        {"inputs_used": ["arg__name"]},
        {"inputs_used": ("name",)},
        {"pattern": None},
        {"pattern": SHARE},  # a host pattern on fs::read
        {"action": "fs::read"},
    ],
)
def test_access_rejects(changes) -> None:
    fields: dict[str, Any] = {
        "site": "share_doc.py:12:8",
        "function": "share_doc",
        "action": Action.FS_READ,
        "pattern": DOCS,
        "source": "table",
        "inputs_used": ("arg__name",),
    }
    fields.update(changes)
    with pytest.raises((ValueError, TypeError)):
        ResourceAccess(**fields)


# Naming


def test_partition_id_examples() -> None:
    assert partition_id("share_doc", 2, "fs_read") == "share_doc__p2_fs_read"
    assert partition_id("share_doc", 1, "none") == "share_doc__p1_none"
    assert partition_id("share_doc", 4, "mixed") == "share_doc__p4_mixed"


@pytest.mark.parametrize(
    ("tool", "index", "suffix"),
    [
        ("share-doc", 1, "fs_read"),
        ("share_doc", -1, "fs_read"),
        ("share_doc", True, "fs_read"),
        ("share_doc", 1, "fs::read"),
        ("share_doc", 1, "http_get"),
    ],
)
def test_partition_id_rejects(tool, index, suffix) -> None:
    with pytest.raises(ValueError):
        partition_id(tool, index, suffix)


def test_partition_suffix() -> None:
    read_docs = access(3, Action.FS_READ, DOCS)
    assert partition_suffix([]) == "none"
    assert partition_suffix([read_docs, access(4, Action.FS_READ, DOCS)]) == "fs_read"
    # Same action, different pattern: not one grant.
    assert partition_suffix([read_docs, access(2, Action.FS_READ, TOKEN)]) == "mixed"


@pytest.mark.parametrize(
    ("source", "var", "name"),
    [
        ("arg", "name", "arg__name"),
        ("p2", "token", "p2__token"),
        ("p10", "x_1", "p10__x_1"),
        ("local", "url", "local__url"),
    ],
)
def test_parameter_name_round_trip(source, var, name) -> None:
    assert parameter_name(source, var) == name
    assert name.isidentifier()
    assert split_parameter_name(name) == (source, var)


def test_parameter_name_keeps_dunder_in_var() -> None:
    assert split_parameter_name("p1__a__b") == ("p1", "a__b")


@pytest.mark.parametrize(
    ("source", "var"),
    [("p0", "x"), ("p", "x"), ("args", "x"), ("arg", "1x"), ("arg", "")],
)
def test_parameter_name_rejects(source, var) -> None:
    with pytest.raises(ValueError):
        parameter_name(source, var)


def test_split_parameter_name_rejects() -> None:
    with pytest.raises(ValueError):
        split_parameter_name("token")
    with pytest.raises(ValueError):
        split_parameter_name("q1__token")


# Partition


def test_share_doc_partitions() -> None:
    token = access(2, Action.FS_READ, TOKEN)
    docs = access(3, Action.FS_READ, DOCS)
    upload = access(4, Action.NET_CONNECT, SHARE)
    parts = [
        Partition("share_doc__p1_fs_read", 1, Action.FS_READ, TOKEN, (2, 2), [token]),
        Partition("share_doc__p2_fs_read", 2, Action.FS_READ, DOCS, (3, 3), [docs]),
        Partition(
            "share_doc__p3_net_connect", 3, Action.NET_CONNECT, SHARE, (4, 4), [upload]
        ),
        Partition("share_doc__p4_none", 4, None, None, (5, 6)),
    ]
    assert [part.tool for part in parts] == ["share_doc"] * 4
    assert [part.privileged for part in parts] == [True, True, True, False]
    assert parts[0].grants != parts[1].grants  # two reads, two grants


def test_partition_tool_name_may_contain_marker() -> None:
    part = Partition("a__pb__p1_none", 1, None, None, (1, 1))
    assert part.tool == "a__pb"


def test_mixed_partition_needs_reason() -> None:
    both = [access(2, Action.FS_READ, TOKEN), access(3, Action.NET_CONNECT, SHARE)]
    part = Partition(
        "t__p1_mixed", 1, None, None, (2, 3), both, coarsened="mixed_helper"
    )
    assert len(part.grants) == 2
    with pytest.raises(ValueError, match="coarsened"):
        Partition("t__p1_mixed", 1, None, None, (2, 3), both)


@pytest.mark.parametrize(
    ("pid", "index", "action", "pattern", "span", "accesses"),
    [
        # id says fs_read but there are no accesses
        ("t__p1_fs_read", 1, Action.FS_READ, TOKEN, (1, 1), []),
        # id index differs from index
        ("t__p2_none", 1, None, None, (1, 1), []),
        # action disagrees with the accesses
        ("t__p1_fs_read", 1, Action.FS_WRITE, TOKEN, (2, 2), "token"),
        # pattern disagrees with the accesses
        ("t__p1_fs_read", 1, Action.FS_READ, DOCS, (2, 2), "token"),
        # a no-access partition with an action
        ("t__p1_none", 1, Action.FS_READ, None, (1, 1), []),
        # bad spans
        ("t__p1_none", 1, None, None, (3, 2), []),
        ("t__p1_none", 1, None, None, (0, 2), []),
        # id without the marker
        ("t_p1_none", 1, None, None, (1, 1), []),
    ],
)
def test_partition_rejects(pid, index, action, pattern, span, accesses) -> None:
    if accesses == "token":
        accesses = [access(2, Action.FS_READ, TOKEN)]
    with pytest.raises(ValueError):
        Partition(pid, index, action, pattern, span, accesses)


def test_decorator_partition_is_index_zero() -> None:
    """D60: the tool's own decorators are partition 0, always `mixed`."""
    part = Partition("t__p0_mixed", 0, None, None, (0, 0), [], coarsened="decorator")
    assert part.id == partition_id("t", 0, "mixed")
    with pytest.raises(ValueError):
        Partition("t__p0_mixed", 0, None, None, (1, 2), [], coarsened="decorator")
