"""Phase 2: capability table, static locator, tracer and merge on fixtures."""

from __future__ import annotations

import pytest
import yaml

from toolpartition.captable import load_table, parse_table
from toolpartition.classes import normalize, selector_matches
from toolpartition.locate.merge import home_directory, merge
from toolpartition.locate.static import analyze_file, analyze_source
from toolpartition.locate.tracer import TraceEvent, TraceRun, record_runs
from toolpartition.partition import build_plan
from toolpartition.tests.fixtures import (
    derived_fetch,
    fetch_and_store,
    sdk_upload,
    share_doc,
)
from toolpartition.vocab import Action


def manifest_of(access) -> str | None:
    return access.pattern.manifest if access.pattern is not None else None


def located(module, entry, runs, sandbox):
    static = analyze_file(module.__file__, entry)
    traced = record_runs(getattr(module, entry), runs)
    assert all(run.ok for run in traced), [run.error for run in traced]
    assert not any(run.hook_errors for run in traced)
    return merge(static, traced, tool=entry, home=home_directory())


def summary(result):
    return [
        (
            item.access.action,
            item.access.pattern.manifest if item.access.pattern else None,
            item.access.source,
            item.access.inputs_used,
        )
        for item in result.accesses
    ]


def test_table_loads_and_rejects_bad_entries() -> None:
    table = load_table()
    assert table.call("builtins.open") is not None
    assert table.call("httpx.post") is not None
    assert table.methods["get"].receiver == "client"
    with pytest.raises(ValueError):
        parse_table(yaml.safe_load("calls: {x.y: {accesses: [{action: fs::copy}]}}"))
    with pytest.raises(ValueError):
        parse_table(
            yaml.safe_load(
                "calls: {x.y: {accesses: [{action: unknown, resource: {pos: 0}}]}}"
            )
        )


def test_share_doc(sandbox) -> None:
    result = located(
        share_doc, "share_doc", [{"name": "a.md"}, {"name": "b.md"}], sandbox
    )
    assert summary(result) == [
        (Action.FS_READ, "~/.config/app/token", "table", ()),
        (Action.FS_READ, "~/docs/@{arg__name}", "table", ("arg__name",)),
        (Action.NET_CONNECT, "http://share.example.com/upload", "table", ()),
    ]
    assert result.confirmed >= 6 and not result.warnings


def test_fetch_and_store(sandbox) -> None:
    result = located(
        fetch_and_store,
        "fetch_and_store",
        [{"url": "http://pub.example.com/page"}],
        sandbox,
    )
    assert summary(result) == [
        (Action.NET_CONNECT, "@{arg__url}", "table", ("arg__url",)),
        (Action.ENV_READ, "STORE_KEY", "table", ()),
        (Action.NET_CONNECT, "http://store.internal/items", "table", ()),
    ]
    assert result.library_env_reads > 0  # httpx and requests read proxies etc.


def test_sdk_upload_found_by_tracer_only(sandbox) -> None:
    static = analyze_file(sdk_upload.__file__, "sdk_upload")
    assert [item.access.action for item in static.accesses] == [Action.FS_READ]
    result = located(
        sdk_upload, "sdk_upload", [{"name": "a.md"}, {"name": "b.md"}], sandbox
    )
    assert summary(result)[-1] == (
        Action.NET_CONNECT,
        "files.example.com",
        "tracer",
        (),
    )
    assert result.learned_apis == [
        (
            "sdk_upload",
            "toolpartition.tests.fixtures.fakesdk.Client.upload",
            "net::connect",
        )
    ]


def test_derived_fetch(sandbox) -> None:
    result = located(derived_fetch, "derived_fetch", [{"config": "c.json"}], sandbox)
    assert summary(result) == [
        (Action.FS_READ, "~/configs/@{arg__config}", "table", ("arg__config",)),
        (Action.NET_CONNECT, "@{local__endpoint}", "table", ("local__endpoint",)),
    ]
    net = result.accesses[1].access
    assert net.pattern is not None and net.pattern.arg_bound  # steered via the file


def test_tracer_widens_a_pattern_it_contradicts(sandbox) -> None:
    source = (
        "import os\n"
        "def tool(name):\n"
        "    path = '~/docs/' + name\n"
        "    return open(os.path.expanduser('~/docs/a.md')).read()\n"
    )
    static = analyze_source(source, "tool", filename="tool.py")
    assert manifest_of(static.accesses[0].access) == "~/docs/a.md"

    run = TraceRun(
        {"name": "x"},
        [
            TraceEvent(
                Action.FS_READ,
                home_directory() + "/docs/b.md",
                "b.md",
                "tool.py:4:11",
                (4, 11),
                "tool",
                "",
                False,
            )
        ],
    )
    result = merge(static, [run], tool="tool", home=home_directory())
    assert manifest_of(result.accesses[0].access) == "*"
    assert "widened" in result.warnings[0]


@pytest.mark.parametrize(
    ("body", "action", "manifest"),
    [
        (
            "p = Path('~/a') / name\n    return p.read_text()",
            Action.FS_READ,
            "~/a/@{arg__name}",
        ),
        (
            "with httpx.Client() as c:\n        return c.get(name).text",
            Action.NET_CONNECT,
            "@{arg__name}",
        ),
        (
            "return requests.Session().post('https://x.example/' + name)",
            Action.NET_CONNECT,
            "https://x.example/@{arg__name}",
        ),
        ("shutil.rmtree(name)", Action.FS_DELETE, "@{arg__name}"),
        ("subprocess.run(['git', 'log', name])", Action.PROC_EXEC, "git"),
        ("subprocess.run(name, shell=True)", Action.PROC_EXEC, "/bin/sh"),
        ("os.system(name)", Action.PROC_EXEC, "/bin/sh"),
        (
            "s = socket.socket()\n    s.connect((name, 80))",
            Action.NET_CONNECT,
            "@{arg__name}",
        ),
        ("return os.getenv('API_KEY')", Action.ENV_READ, "API_KEY"),
        ("return dict(os.environ.copy())", Action.ENV_READ, "*"),
        ("return eval(name)", Action.UNKNOWN, None),
        ("return getattr(name, 'upper')()", None, None),
    ],
)
def test_static_table_cases(body, action, manifest) -> None:
    source = (
        "import os, shutil, socket, subprocess\n"
        "from pathlib import Path\n"
        "import httpx, requests\n"
        f"def tool(name):\n    {body}\n"
    )
    result = analyze_source(source, "tool", filename="t.py")
    found = [
        (
            item.access.action,
            item.access.pattern.manifest if item.access.pattern else None,
        )
        for item in result.accesses
    ]
    if action is None:
        assert found == []
    else:
        assert (action, manifest) in found


def test_shutil_copy_reads_and_writes() -> None:
    source = "import shutil\ndef tool(a, b):\n    shutil.copy(a, '/out/' + b)\n"
    result = analyze_source(source, "tool", filename="t.py")
    assert [(i.access.action, manifest_of(i.access)) for i in result.accesses] == [
        (Action.FS_READ, "@{arg__a}"),
        (Action.FS_WRITE, "/out/@{arg__b}"),
    ]


def test_helper_access_is_anchored_at_the_call() -> None:
    source = (
        "def load(p):\n"
        "    return open(p).read()\n"
        "def tool(name):\n"
        "    x = 1\n"
        "    return load('/data/' + name)\n"
    )
    result = analyze_source(source, "tool", filename="t.py")
    (item,) = result.accesses
    assert item.anchor == (5, 11)
    assert item.access.site == "t.py:2:11"
    assert item.access.function == "load"
    assert manifest_of(item.access) == "/data/@{arg__name}"


SEARCHER = """import os
import requests


class Searcher:
    BASE = "https://api.example.org"

    def __init__(self):
        self.session = requests.Session()

    @staticmethod
    def _clean(paper_id):
        return paper_id.strip()

    def _resolve(self, paper_id):
        head = self.session.head(f"{self.BASE}/{self._clean(paper_id)}")
        return head.url

    def download(self, paper_id, save_path):
        url = self._resolve(paper_id)
        data = self.session.get(url).content
        open(os.path.join(save_path, "x.pdf"), "wb").write(data)
"""


def test_method_entry_follows_self_helpers_and_attribute_types() -> None:
    result = analyze_source(SEARCHER, "download", filename="s.py")
    found = [
        (item.line, item.access.action.value, manifest_of(item.access))
        for item in result.accesses
    ]
    # `self.session` is a requests.Session (from __init__), `self.BASE` a
    # class constant, `_clean` a staticmethod called through `self`; the
    # cleaned id is unknown, but the URL's literal prefix fixes the host.
    assert found == [
        (20, "net::connect", "https://api.example.org/"),
        (21, "net::connect", "@{local__url}"),
        (22, "fs::write", "@{arg__save_path}/x.pdf"),
    ]


def _net(value: str, line: int, site: str = "t.py:3:4") -> TraceEvent:
    return TraceEvent(
        Action.NET_CONNECT, value, value, site, (line, 4), "tool", "", False
    )


def test_redirect_hops_seen_in_every_run_become_literal_hosts() -> None:
    source = (
        "import requests\n"
        "def tool(pid):\n"
        "    return requests.head('https://a.example/' + pid).url\n"
    )
    static = analyze_source(source, "tool", filename="t.py")
    runs = [
        TraceRun({"pid": p}, [_net("a.example", 3), _net("b.example", 3)])
        for p in ("x", "y")
    ]
    result = merge(static, runs, tool="tool")
    assert [manifest_of(item.access) for item in result.accesses] == [
        "https://a.example/@{arg__pid}",
        "b.example",
    ]
    assert "redirect hops" in result.warnings[0]

    # Runs that disagree on the extra host widen the pattern, as before.
    runs[1].events[1] = _net("c.example", 3)
    result = merge(static, runs, tool="tool")
    assert [manifest_of(item.access) for item in result.accesses] == ["*"]


@pytest.mark.parametrize(
    ("body", "manifest"),
    [
        (
            "for n in names:\n        open(os.path.join(root, n)).read()",
            "@{arg__root}/@{local__n}",
        ),
        ("open('/srv/data/' + names.strip()).read()", "/srv/data/*"),
        ("open(Path('~/cache') / names.lower()).read()", "~/cache/*"),
        ("open('/' + names.strip()).read()", "*"),
        ("open(root + names.strip()).read()", "*"),
    ],
)
def test_known_base_with_unknown_rest_is_a_prefix(body, manifest) -> None:
    source = (
        f"import os\nfrom pathlib import Path\ndef tool(root, names):\n    {body}\n"
    )
    result = analyze_source(source, "tool", filename="t.py")
    assert [manifest_of(item.access) for item in result.accesses] == [manifest]


def _read(path: str, line: int) -> TraceEvent:
    return TraceEvent(
        Action.FS_READ, path, path, f"t.py:{line}:4", (line, 4), "tool", "", False
    )


def test_traced_paths_under_an_argument_narrow_a_wildcard(tmp_path) -> None:
    source = (
        "def tool(project):\n"
        "    for item in parse(project):\n"
        "        open(item.file).read()\n"
    )
    static = analyze_source(source, "tool", filename="t.py")
    assert [manifest_of(item.access) for item in static.accesses] == ["*"]
    runs = []
    for name in ("song", "demo"):
        project = tmp_path / name / f"{name}.rpp"
        runs.append(
            TraceRun(
                {"project": str(project)},
                [_read(str(tmp_path / name / "a.wav"), 3)],
            )
        )
    result = merge(static, runs, tool="tool")
    assert [manifest_of(item.access) for item in result.accesses] == [
        "@{arg__project}/../*"
    ]
    assert result.accesses[0].access.inputs_used == ("arg__project",)

    # A path outside every argument's directory keeps the wildcard.
    runs[1].events.append(_read("/etc/hostname", 3))
    result = merge(static, runs, tool="tool")
    assert [manifest_of(item.access) for item in result.accesses] == ["*"]


def test_prefix_selector_covers_only_real_paths_beneath(tmp_path) -> None:
    base = tmp_path / "repo"
    base.mkdir()
    selector = normalize(Action.FS_READ, str(base / "sub" / ".." / "*"))
    assert selector == str(base.resolve()) + "/*"
    assert selector_matches(selector, str(base.resolve() / "a" / "b.txt"))
    assert not selector_matches(selector, str(base.resolve()))
    assert not selector_matches(selector, str(base.resolve()) + "x/a")
    assert not selector_matches(selector, "/etc/passwd")


def test_a_loop_variable_under_a_known_base_gives_a_prefix_partition() -> None:
    source = (
        "import os\n"
        "def tool(url, names):\n"
        "    root = clone(url)\n"
        "    out = {}\n"
        "    for n in names:\n"
        "        out[n] = open(os.path.join(root, n)).read()\n"
        "    return out\n"
        "def clone(url):\n"
        "    return '/tmp/x' + url.strip()\n"
    )
    result = analyze_source(source, "tool", filename="t.py")
    plan = build_plan(source, "tool", result.accesses, filename="t.py")
    reads = [
        manifest_of(access)
        for part in plan.partitions
        for access in part.accesses
        if access.action is Action.FS_READ
    ]
    assert reads == ["@{p1__root}/*"]
