"""Phases 3-4: partition plans and rewrites of the fixtures."""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

import pytest

from toolpartition.locate.static import analyze_source
from toolpartition.partition import build_plan
from toolpartition.pipeline import load, partition_tool
from toolpartition.rewrite import RewriteError, rewrite
from toolpartition.tests.fixtures import (
    branchy,
    derived_fetch,
    fetch_and_store,
    guarded,
    sdk_upload,
    share_doc,
)

SNAPSHOT = Path(__file__).with_name("snapshots") / "share_doc__tp.py.snap"

CASES = [
    (share_doc.share_doc, [{"name": "a.md"}, {"name": "b.md"}]),
    (fetch_and_store.fetch_and_store, [{"url": "http://pub.example.com/page"}]),
    (sdk_upload.sdk_upload, [{"name": "a.md"}]),
    (derived_fetch.derived_fetch, [{"config": "c.json"}]),
    (guarded.guarded, [{"name": "a.md"}, {"name": "missing.md"}]),
    (
        branchy.branchy,
        [
            {"name": "a.md", "mode": "a", "items": "x,yy"},
            {"name": "b.md", "mode": "b", "items": ""},
        ],
    ),
]


def plan_of(source: str, entry: str):
    result = analyze_source(source, entry, filename="t.py")
    return build_plan(source, entry, result.accesses, filename="t.py")


def ids(plan):
    return [part.id.split("__", 1)[1] for part in plan.partitions]


def test_share_doc_partitions() -> None:
    plan = plan_of(Path(share_doc.__file__).read_text(), "share_doc")
    assert ids(plan)[:3] == ["p1_fs_read", "p2_fs_read", "p3_net_connect"]
    assert plan.partitions[0].pattern != plan.partitions[1].pattern


def test_adjacent_reads_of_one_pattern_merge() -> None:
    source = (
        "def t(a):\n"
        "    x = open('/d/' + a).read()\n"
        "    y = open('/d/' + a).read()\n"
        "    return x + y\n"
    )
    assert ids(plan_of(source, "t")) == ["p1_fs_read", "p2_none"]


def test_if_with_different_reads_is_descended() -> None:
    plan = plan_of(Path(branchy.__file__).read_text(), "branchy")
    assert ids(plan)[1:3] == ["p2_fs_read", "p3_fs_read"]
    assert plan.partitions[1].stmt_span == (12, 12)


def test_async_tool_is_cut_like_any_other() -> None:
    source = (
        "import httpx\n"
        "async def t(a):\n"
        "    x = open('/d/' + a).read()\n"
        "    async with httpx.AsyncClient() as c:\n"
        "        await c.post('http://h.example/', content=x)\n"
    )
    plan = plan_of(source, "t")
    assert ids(plan) == ["p1_fs_read", "p2_net_connect"]  # D31


def test_mixed_helper_and_loop_break() -> None:
    source = (
        "import httpx\n"
        "def helper(p):\n"
        "    return httpx.get(open(p).read()).text\n"
        "def t(a):\n"
        "    return helper('/d/' + a)\n"
    )
    plan = plan_of(source, "t")
    assert ids(plan) == ["p1_mixed"] and plan.partitions[0].coarsened == "mixed_helper"
    looped = (
        "def t(names):\n"
        "    for n in names:\n"
        "        x = open('/a/' + n).read()\n"
        "        if x:\n"
        "            break\n"
        "        open('/b/' + n, 'w').write(x)\n"
    )
    plan = plan_of(looped, "t")
    assert ids(plan) == ["p1_mixed"] and plan.partitions[0].coarsened == "one_statement"


def test_generator_is_refused() -> None:
    source = "def t(a):\n    yield open(a).read()\n"
    with pytest.raises(RewriteError):
        rewrite(source, plan_of(source, "t"), "t")


@pytest.mark.parametrize(
    ("function", "examples"), CASES, ids=lambda c: getattr(c, "__name__", "")
)
def test_rewrite_preserves_outputs(function, examples, sandbox, tmp_path) -> None:
    result = partition_tool(function, examples, out=tmp_path / "out")
    ast.parse(result.rewritten)
    for example in examples:
        assert result.driver(**example) == function(**example)
    # The driver keeps name, signature and docstring.
    assert result.driver.__doc__ == function.__doc__
    assert getattr(result.driver, "__name__", None) == function.__name__

    assert inspect.signature(result.driver) == inspect.signature(function)


def test_rewrite_is_deterministic_and_matches_snapshot(tmp_path) -> None:
    source = Path(share_doc.__file__).read_text()
    first = rewrite(source, plan_of(source, "share_doc"), "share_doc")
    second = rewrite(source, plan_of(source, "share_doc"), "share_doc")
    assert first == second
    assert first == SNAPSHOT.read_text()
    module = load(first, "share_doc_snapshot_tp", tmp_path)
    assert hasattr(module, "share_doc__p2_fs_read")


NESTED = '''import os


def create_server(root):
    registry = {}

    def tool(f):
        registry[f.__name__] = f
        return f

    @tool
    def read_two(name: str) -> str:
        """Read a config file and a named document."""
        cfg = open(os.path.join(root, "cfg")).read()
        doc = open(os.path.join(root, "docs", name)).read()
        return cfg + doc

    return registry
'''


def test_nested_tool_is_found_partitioned_and_rewritten(tmp_path) -> None:
    result = analyze_source(NESTED, "read_two", filename="n.py")
    patterns = [
        item.access.pattern.manifest for item in result.accesses if item.access.pattern
    ]
    # `root` belongs to the enclosing factory and is bound at partition entry.
    assert patterns == ["@{local__root}/cfg", "@{local__root}/docs/@{arg__name}"]
    plan = build_plan(NESTED, "read_two", result.accesses, filename="n.py")
    assert ids(plan) == ["p1_fs_read", "p2_fs_read", "p3_none"]
    module = load(rewrite(NESTED, plan, "read_two"), "nested_tp", tmp_path)
    (tmp_path / "docs").mkdir()
    (tmp_path / "cfg").write_text("C")
    (tmp_path / "docs" / "x").write_text("X")
    assert module.create_server(str(tmp_path))["read_two"]("x") == "CX"


METHOD = '''import os


class Store:
    def __init__(self, root):
        self.root = root

    def read_two(self, name):
        """Read a config file and a named document."""
        cfg = open(os.path.join(self.root, "cfg")).read()
        doc = open(os.path.join(self.root, "docs", name)).read()
        return cfg + doc
'''


def test_method_partitions_are_hoisted_out_of_the_class(tmp_path) -> None:
    result = analyze_source(METHOD, "read_two", filename="m.py")
    plan = build_plan(METHOD, "read_two", result.accesses, filename="m.py")
    out = rewrite(METHOD, plan, "read_two")
    tree = ast.parse(out)
    top = [node.name for node in tree.body if isinstance(node, ast.FunctionDef)]
    assert top and all(name.startswith("read_two__p") for name in top)
    (cls,) = [node for node in tree.body if isinstance(node, ast.ClassDef)]
    assert [n.name for n in cls.body if isinstance(n, ast.FunctionDef)] == [
        "__init__",
        "read_two",
    ]
    # `__tp_x` is mangled inside the class body; aliases make it resolve.
    assert "_Store__tp_partition = __tp_partition" in out
    module = load(out, "method_tp", tmp_path)
    (tmp_path / "docs").mkdir()
    (tmp_path / "cfg").write_text("C")
    (tmp_path / "docs" / "x").write_text("X")
    assert module.Store(str(tmp_path)).read_two("x") == "CX"


def test_method_using_super_is_refused() -> None:
    source = (
        "class A:\n"
        "    def t(self, a):\n"
        "        x = open('/d/' + a).read()\n"
        "        return super().t(x)\n"
    )
    with pytest.raises(RewriteError):
        rewrite(source, plan_of(source, "t"), "t")


def test_bare_tuple_return_stays_one_value(tmp_path) -> None:
    # `return a, b` in a partition must return the tuple, not spread it into
    # the partition's `(status, value, *outputs)` result.
    source = (
        "def t(a):\n"
        "    x = open('/etc/hostname').read()\n"
        "    y = open('/etc/' + a).read()\n"
        "    return x, y\n"
    )
    module = load(rewrite(source, plan_of(source, "t"), "t"), "tuple_tp", tmp_path)
    assert module.t("hostname") == (
        open("/etc/hostname").read(),
        open("/etc/hostname").read(),
    )
