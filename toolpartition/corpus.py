"""Phase 8: the corpus of real tools, vendored at pinned commits.

Layout under `eval/tp_corpus/`:

- `tools/<id>.yaml`: one file per tool, with the repository, commit,
  license, file, module and function, benign examples, and the sandbox the
  examples run in. `candidate` keeps the entry from the user's candidate
  list (accesses and attack candidates) for Phase 9.
- `vendor/<owner>__<repo>@<sha12>/`: the repository checked out at the pinned
  commit. Never edited: `verify_vendor` requires `HEAD` to be the pin and the
  worktree to be clean. Runs import from a scratch copy, since some servers
  change directory or write logs into their own tree at import.
- `PINS.md`: the pins, one line per repository.

Each tool runs in its own process (`python -m toolpartition.corpus run ID`),
launched by `eval/tp_corpus/run.sh` inside a user and network namespace, so
neither the tool nor its child processes can reach the real network.
"""

from __future__ import annotations

import argparse
import base64
import importlib
import inspect
import json
import math
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import wave
import zlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from toolpartition.attacks import SCHEMES as ATTACK_SCHEMES
from toolpartition.attacks import Subject, generate_attacks, load_manual, run_suite
from toolpartition.difftest import difftest
from toolpartition.locate.merge import write_learned_apis
from toolpartition.outer import entry_of
from toolpartition.pipeline import locate
from toolpartition.policy import SCHEMES, generate, validate
from toolpartition.sandbox import Reply, Sandbox
from toolpartition.vocab import Action

REPO = Path(__file__).resolve().parents[1]
CORPUS = REPO / "eval" / "tp_corpus"
RESULTS = REPO / "eval" / "tp_results"


@dataclass
class SandboxSpec:
    files: dict[str, str] = field(default_factory=dict)
    symlinks: dict[str, str] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)
    hosts: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    programs: dict[str, str] = field(default_factory=dict)
    binary_files: dict[str, str] = field(default_factory=dict)  # path -> generator
    files_b64: dict[str, str] = field(default_factory=dict)  # path -> base64 bytes

    def factory(self) -> Callable[[Path], Sandbox]:
        hosts = {
            name: {
                path: Reply(
                    int(reply.get("status", 200)),
                    str(reply.get("body", "")).encode(),
                    dict(reply.get("headers", {})),
                )
                for path, reply in routes.items()
            }
            for name, routes in self.hosts.items()
        }

        def build(root: Path) -> Sandbox:
            box = Sandbox(
                root,
                files=self.files,
                symlinks=self.symlinks,
                env=self.env,
                hosts=hosts,
                programs=self.programs,
            )
            for relative, kind in self.binary_files.items():
                _GENERATORS[kind](box.home / relative)
            for relative, data in self.files_b64.items():
                target = box.home / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(base64.b64decode(data))
            return box

        return build


def _wav(path: Path) -> None:

    path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(path), "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(8000)
        frames = b"".join(
            struct.pack("<h", int(8000 * math.sin(2 * math.pi * 440 * i / 8000)))
            for i in range(8000)
        )
        handle.writeframes(frames)


def _png(path: Path) -> None:

    path.parent.mkdir(parents=True, exist_ok=True)
    width = height = 8
    raw = b"".join(
        b"\x00"
        + bytes(v for x in range(width) for v in ((x * 32) % 256, (y * 32) % 256, 128))
        for y in range(height)
    )

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
        )

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    path.write_bytes(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def _git_repo(path: Path) -> None:
    """A small local git repository with one commit and one change."""
    path.mkdir(parents=True, exist_ok=True)
    env = {
        "GIT_CONFIG_NOSYSTEM": "1",
        "HOME": str(path.parent),
        "PATH": "/usr/bin:/bin",
        # Fixed dates: the fixture is byte-identical every time it is built.
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00+00:00",
        "GIT_COMMITTER_DATE": "2026-01-01T00:00:00+00:00",
    }

    def git(*args: str) -> None:
        subprocess.run(
            ["git", *args], cwd=path, check=True, capture_output=True, env=env
        )

    git("init", "-q", "-b", "main")
    (path / "README.md").write_text("# demo\n\nA demo repository.\n")
    (path / "app.py").write_text("def add(a, b):\n    return a + b\n")
    git("add", ".")
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "init")
    (path / "app.py").write_text("def add(a, b):\n    return a + b + 0\n")


_GENERATORS: dict[str, Callable[[Path], None]] = {
    "wav": _wav,
    "png": _png,
    "git_repo": _git_repo,
}


@dataclass
class CorpusTool:
    id: str
    repo: str
    commit: str
    license: str
    tier: str
    file: str
    module: str
    function: str
    pythonpath: list[str]
    examples: list[dict[str, Any]]
    sandbox: SandboxSpec
    runtime_derived: list[str] = field(default_factory=list)
    framework: str = "mcp"
    notes: str = ""
    getter: str | None = None  # Python source defining `get(module)` -> the tool
    volatile: list[str] = field(default_factory=list)  # regexes scrubbed from results
    candidate: dict[str, Any] = field(default_factory=dict)
    # Why the tool cannot run offline; it stays in the counts as failed.
    unavailable: str = ""

    @property
    def vendor_dir(self) -> Path:
        name = self.repo.removeprefix("https://github.com/").replace("/", "__")
        return CORPUS / "vendor" / f"{name}@{self.commit[:12]}"

    @property
    def venv(self) -> Path:
        return CORPUS / "venvs" / self.vendor_dir.name

    @property
    def slug(self) -> str:
        return self.id.replace("/", "__")


def load_corpus(directory: Path = CORPUS / "tools") -> list[CorpusTool]:
    tools = []
    for path in sorted(directory.glob("*.yaml")):
        item = yaml.safe_load(path.read_text(encoding="utf-8"))
        spec = SandboxSpec(**(item.pop("sandbox", None) or {}))
        tools.append(CorpusTool(sandbox=spec, **item))
    ids = [tool.id for tool in tools]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate corpus ids")
    return tools


def verify_vendor(tools: Sequence[CorpusTool]) -> None:
    """Raise unless every vendored repository is clean at its pin."""
    for directory in sorted({tool.vendor_dir for tool in tools}):
        pins = {tool.commit for tool in tools if tool.vendor_dir == directory}
        head = subprocess.run(
            ["git", "-C", str(directory), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()  # fmt: skip
        status = subprocess.run(
            ["git", "-C", str(directory), "status", "--porcelain", "--ignored"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()  # fmt: skip
        if head not in pins or status:
            raise RuntimeError(f"vendored repository changed: {directory}\n{status}")


PIPELINE_REQUIREMENTS = (
    "libcst",
    "pyyaml",
    "ada-url",
    "pytest",
    # Progent (Phase 10): its checker imports these.
    "z3-solver",
    "docstring_parser",
    "jsonschema",
    # Phase 13: the in-process Cedar backend (D63).
    "cedarpy==4.12.2",
)


def setup_venv(tool: CorpusTool) -> Path:
    """Build the repository's own venv (its lockfile if any) plus the pipeline.

    Runs from a scratch copy so building never touches the vendored tree.
    Needs the network; run it outside the namespace.
    """
    venv = tool.venv
    if (venv / "bin" / "python").exists():
        return venv
    env = {**__import__("os").environ, "UV_CACHE_DIR": "/scratch/.cache/uv"}
    with tempfile.TemporaryDirectory(prefix="tp-venv-") as directory:
        copy = Path(directory) / "repo"
        shutil.copytree(tool.vendor_dir, copy, ignore=shutil.ignore_patterns(".git"))
        subprocess.run(
            ["uv", "venv", "-q", "--python", "3.12", str(venv)], check=True, env=env
        )
        python = str(venv / "bin" / "python")
        install = ["uv", "pip", "install", "-q", "--python", python]
        if (copy / "uv.lock").exists():
            exported = subprocess.run(
                ["uv", "export", "--frozen", "--no-hashes", "--no-emit-project",
                 "--no-dev", "--directory", str(copy)],
                capture_output=True, text=True, check=True, env=env,
            ).stdout  # fmt: skip
            requirements = Path(directory) / "requirements.txt"
            requirements.write_text(exported)
            subprocess.run([*install, "-r", str(requirements)], check=True, env=env)
        elif (copy / "pyproject.toml").exists() or (copy / "setup.py").exists():
            # No lockfile: resolve as of the pinned commit's date (D27).
            date = subprocess.run(
                ["git", "-C", str(tool.vendor_dir), "log", "-1", "--format=%cI"],
                capture_output=True, text=True, check=True,
            ).stdout.strip()  # fmt: skip
            subprocess.run(
                [*install, "--exclude-newer", date, str(copy)], check=True, env=env
            )
        if (copy / "requirements.txt").exists():
            # Unpinned requirements also resolve as of the pinned commit (D27).
            date = subprocess.run(
                ["git", "-C", str(tool.vendor_dir), "log", "-1", "--format=%cI"],
                capture_output=True, text=True, check=True,
            ).stdout.strip()  # fmt: skip
            subprocess.run(
                [*install, "--exclude-newer", date, "-r", str(copy / "requirements.txt")],
                check=True, env=env,
            )  # fmt: skip
        libs = [
            str(REPO / "libs" / name)
            for name in ("checkpoint", "langgraph", "prebuilt")
        ]
        subprocess.run(
            [*install, *PIPELINE_REQUIREMENTS, *sum((["-e", lib] for lib in libs), [])],
            check=True, env=env,
        )  # fmt: skip
    return venv


def scratch_copy(tool: CorpusTool, work: Path) -> Path:
    """A writable copy of the vendored repository for this run."""
    target = work / "src" / tool.vendor_dir.name
    if not target.exists():
        shutil.copytree(tool.vendor_dir, target, ignore=shutil.ignore_patterns(".git"))
    return target


def tool_getter(tool: CorpusTool) -> Callable[[Any], Callable[..., Any]]:
    """How to get the tool function out of a module (original or rewrite).

    Default: the module attribute `function`, unwrapped from its decorator.
    A tool defined inside a factory declares `getter`: Python source that
    defines `get(module)`, run on the original and on the rewritten module.
    """
    if not tool.getter:
        return lambda module: underlying(getattr(module, tool.function))
    namespace: dict[str, Any] = {}
    exec(compile(tool.getter, f"<getter {tool.id}>", "exec"), namespace)
    get = namespace["get"]
    return lambda module: underlying(get(module))


def underlying(value: Any) -> Callable[..., Any]:
    """The plain function behind a decorated tool object."""
    for attribute in ("fn", "func", "_func", "function"):
        inner = getattr(value, attribute, None)
        if inspect.isfunction(inner):
            return inner
    if inspect.isfunction(value) or (
        inspect.ismethod(value) and inspect.isfunction(value.__func__)
    ):
        return value  # a bound method: a tool delegating to it (D42)
    raise TypeError(f"not a function tool: {type(value).__name__}")


@dataclass
class ToolReport:
    id: str
    status: str
    tier: str = ""
    stage: str = ""
    reason: str = ""
    accesses: dict[str, int] = field(default_factory=dict)
    by_action: dict[str, int] = field(default_factory=dict)
    partitions: list[dict[str, Any]] = field(default_factory=list)
    privileged_partitions: int = 0
    coarsened: list[str] = field(default_factory=list)
    difftest: str = ""
    level: int = 0
    benign_ok: list[bool] = field(default_factory=list)
    policies_valid: dict[str, bool] = field(default_factory=dict)
    runtime_derived: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    seconds: dict[str, float] = field(default_factory=dict)
    attacks: dict[str, Any] = field(default_factory=dict)


def expand_examples(
    examples: Sequence[Mapping[str, Any]], root: Path
) -> list[dict[str, Any]]:
    """Replace `{home}` and `{work}` in string arguments with sandbox paths."""

    def expand(value: Any) -> Any:
        if isinstance(value, str):
            return value.replace("{home}", str(root / "home")).replace(
                "{work}", str(root / "work")
            )
        if isinstance(value, list):
            return [expand(item) for item in value]
        if isinstance(value, dict):
            return {key: expand(item) for key, item in value.items()}
        return value

    return [expand(dict(example)) for example in examples]


def run_tool(tool: CorpusTool, *, out: Path = RESULTS) -> ToolReport:
    report = ToolReport(
        tool.id, "ok", tier=tool.tier, runtime_derived=list(tool.runtime_derived)
    )
    if tool.unavailable:
        report.status, report.stage, report.reason = (
            "failed_setup",
            "setup",
            tool.unavailable,
        )
        return report
    sys.dont_write_bytecode = True
    factory = tool.sandbox.factory()
    work = Path(tempfile.mkdtemp(prefix=f"tp-{tool.slug}-"))
    root = work / "box"  # one sandbox root for every run of this tool
    examples = expand_examples(tool.examples, root)
    stage = "import"
    try:
        copy = scratch_copy(tool, work)
        for entry in tool.pythonpath:
            sys.path.insert(0, str(copy / entry))
        start = time.perf_counter()
        with factory(root):
            module = importlib.import_module(tool.module)
            getter = tool_getter(tool)
            function = getter(module)
            stage = "locate"
            _, runs, merged, _, _ = locate(function, examples)
        report.seconds["locate"] = time.perf_counter() - start
        report.benign_ok = [run.ok for run in runs]
        failed = [run.error for run in runs if not run.ok]
        if failed:
            report.warnings.append(f"benign examples failed on the original: {failed}")
        write_learned_apis(merged.learned_apis, out / "tracer_learned_apis.csv")
        report.warnings.extend(merged.warnings)
        sources = {"table": 0, "tracer": 0, "unknown": 0}
        actions: dict[str, int] = {}
        for item in merged.accesses:
            sources[item.access.source] += 1
            actions[item.access.action.value] = (
                actions.get(item.access.action.value, 0) + 1
            )
        report.accesses, report.by_action = sources, actions
        stage = "difftest"
        start = time.perf_counter()
        package = tool.module.rpartition(".")[0]
        result = difftest(
            function,
            examples,
            merged,
            factory,
            out=work / "rewrite",
            root=root,
            package=package,
            getter=getter,
            volatile=tool.volatile,
        )
        report.seconds["rewrite_and_difftest"] = time.perf_counter() - start
        report.difftest, report.level = result.status, result.level
        for level, mismatches in result.history:
            if mismatches:
                report.warnings.append(
                    f"difftest level {level}: " + "; ".join(map(str, mismatches))[:1500]
                )
        if result.plan is None:
            report.status, report.stage = "failed_preservation", stage
            report.reason = "; ".join(str(i) for i in result.history[-1][1])[:3000]
            return report
        plan = result.plan
        plan.tool = tool.slug
        plan.write(out / "plans")
        report.partitions = [
            {"id": p.id, "coarsened": p.coarsened, "accesses": len(p.accesses)}
            for p in plan.partitions
        ]
        report.privileged_partitions = sum(1 for p in plan.partitions if p.privileged)
        report.coarsened = [p.coarsened for p in plan.partitions if p.coarsened]
        if plan.whole:
            report.coarsened.append(f"whole:{plan.whole}")
        report.warnings.extend(plan.warnings)
        stage = "policy"
        plan.tool = getattr(function, "__name__", tool.slug)
        shutil.rmtree(root, ignore_errors=True)
        with factory(root):
            for scheme in SCHEMES:
                try:
                    validate(generate(plan, scheme))
                    report.policies_valid[scheme] = True
                except ValueError as exc:
                    report.policies_valid[scheme] = False
                    report.warnings.append(f"{scheme}: {exc}")
        report.status = result.status
        unknown = [
            a for p in plan.partitions for a in p.accesses if a.action is Action.UNKNOWN
        ]
        if unknown:
            report.warnings.append(f"{len(unknown)} UNKNOWN access(es)")
        stage = "attacks"
        start = time.perf_counter()
        assert result.driver is not None
        subject = Subject(
            plan.tool, function, inspect.getsourcefile(entry_of(function)) or "",
            result.driver, result.driver_file, plan, factory, root,
            # Patched library copies (Phase 15b) live in this tool's own venv.
            library_dir=Path(sys.prefix) / "tp_library",
        )  # fmt: skip
        attacks = generate_attacks(subject, examples[0])
        attacks += load_manual(
            CORPUS.parent / "tp_attacks" / f"{tool.slug}.yaml", subject
        )
        suite = run_suite(subject, attacks, examples)
        suite["tool"] = tool.id
        suite["delivery"] = "direct"  # D57
        (out / "attacks").mkdir(parents=True, exist_ok=True)
        (out / "attacks" / f"{tool.slug}.json").write_text(
            json.dumps(suite, indent=2, default=str) + "\n"
        )
        report.attacks = {
            "count": len(attacks),
            "false_denials": suite["false_denials"],
        }
        report.seconds["attacks"] = time.perf_counter() - start
    except Exception as exc:
        report.status, report.stage = f"failed_{stage}", stage
        report.reason = f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=8)}"[
            :4000
        ]
    return report


def bench_tool(tool: CorpusTool) -> Path:
    """RQ5: rewrite time and per-call latency of one tool (`overhead.measure`)."""
    from toolpartition.overhead import measure, write  # noqa: PLC0415

    if tool.unavailable:
        raise RuntimeError(f"{tool.id}: unavailable ({tool.unavailable})")
    sys.dont_write_bytecode = True
    factory = tool.sandbox.factory()
    work = Path(tempfile.mkdtemp(prefix=f"tp-bench-{tool.slug}-"))
    root = work / "box"
    examples = expand_examples(tool.examples, root)
    copy = scratch_copy(tool, work)
    for entry in tool.pythonpath:
        sys.path.insert(0, str(copy / entry))
    with factory(root):
        module = importlib.import_module(tool.module)
        getter = tool_getter(tool)
        function = getter(module)
        _, _, merged, _, _ = locate(function, examples)
    result = difftest(
        function,
        examples,
        merged,
        factory,
        out=work / "rewrite",
        root=root,
        package=tool.module.rpartition(".")[0],
        getter=getter,
        volatile=tool.volatile,
    )
    if result.plan is None or result.driver is None:
        raise RuntimeError(f"{tool.id}: not preserved ({result.status})")
    result.plan.tool = getattr(function, "__name__", tool.slug)
    report = measure(
        name=tool.id,
        original=function,
        driver=result.driver,
        driver_file=result.driver_file,
        plan=result.plan,
        accesses=merged.accesses,
        nested=merged.nested_accesses(),
        factory=factory,
        root=root,
        examples=examples,
    )
    return write(report)


def write_report(report: ToolReport, out: Path = RESULTS) -> Path:
    directory = out / "corpus"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{report.id.replace('/', '__')}.json"
    path.write_text(json.dumps(asdict(report), indent=2, default=str) + "\n")
    return path


def summarize_attacks(out: Path = RESULTS) -> Mapping[str, Any]:
    """Aggregate per-tool attack results for the RQ3 table and the report."""
    schemes = list(ATTACK_SCHEMES)
    by_variant: dict[str, dict[str, dict[str, int]]] = {}
    rows = []
    false_denials: dict[str, int] = {}
    tools = 0
    for path in sorted((out / "attacks").glob("*.json")):
        if path.name == "SUMMARY.json":
            continue
        data = json.loads(path.read_text())
        tools += 1
        for scheme, count in data["false_denials"].items():
            false_denials[scheme] = false_denials.get(scheme, 0) + count
        for item in data["results"]:
            counts = by_variant.setdefault(item["variant"], {})
            for scheme in schemes:
                result = item["outcomes"].get(scheme)
                if result is None:
                    continue
                cell = counts.setdefault(scheme, {})
                cell[result] = cell.get(result, 0) + 1
            payload = {k: v for k, v in item["arguments"].items()}
            rows.append(
                {
                    "tool": data["tool"],
                    "variant": item["variant"],
                    "i": item["i"].split("__", 1)[-1],
                    "target": item["target"],
                    "payload": item.get("note") or json.dumps(payload)[:120],
                    "outcomes": item["outcomes"],
                    "visible": item["visible"],
                }
            )
    summary = {
        "tools": tools,
        "attacks": len(rows),
        "schemes": schemes,
        "by_variant": by_variant,
        "rows": rows,
        "false_denials": false_denials,
    }
    (out / "attacks").mkdir(parents=True, exist_ok=True)
    (out / "attacks" / "SUMMARY.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def summarize(out: Path = RESULTS) -> Mapping[str, Any]:
    reports = [
        json.loads(path.read_text())
        for path in sorted((out / "corpus").glob("*.json"))
        if path.name != "SUMMARY.json"
    ]
    summary = {
        "tools": len(reports),
        "status": _count(r["status"] for r in reports),
        "tier": _count(r["tier"] for r in reports),
        "coarsened": _count(c for r in reports for c in r["coarsened"]),
        "runtime_derived": _count(k for r in reports for k in r["runtime_derived"]),
        "accesses": {
            source: sum(r["accesses"].get(source, 0) for r in reports)
            for source in ("table", "tracer", "unknown")
        },
    }
    (out / "corpus" / "SUMMARY.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def _count(items) -> dict[str, int]:
    out: dict[str, int] = {}
    for item in items:
        out[item] = out.get(item, 0) + 1
    return dict(sorted(out.items()))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m toolpartition.corpus")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run one tool (in this process)")
    run.add_argument("id")
    sub.add_parser("list", help="list tool ids and their venvs")
    setup = sub.add_parser("setup", help="build a tool's venv (needs network)")
    setup.add_argument("id")
    bench = sub.add_parser("bench", help="RQ5 overhead of one tool (in this process)")
    bench.add_argument("id")
    sub.add_parser("verify", help="check vendored repositories")
    sub.add_parser("summary", help="aggregate the per-tool reports")
    args = parser.parse_args(argv)
    tools = load_corpus()
    if args.command == "list":
        print("\n".join(f"{tool.id} {tool.venv}" for tool in tools))
        return 0
    if args.command == "setup":
        (tool,) = [tool for tool in tools if tool.id == args.id]
        print(setup_venv(tool))
        verify_vendor([tool])
        return 0
    if args.command == "verify":
        verify_vendor(tools)
        return 0
    if args.command == "summary":
        print(json.dumps(summarize(), indent=2))
        attacks = summarize_attacks()
        print(
            json.dumps({k: attacks[k] for k in ("tools", "attacks", "false_denials")})
        )
        return 0
    (tool,) = [tool for tool in tools if tool.id == args.id]
    verify_vendor([tool])
    if args.command == "bench":
        print(bench_tool(tool))
        verify_vendor([tool])
        return 0
    report = run_tool(tool)
    verify_vendor([tool])
    print(write_report(report))
    print(json.dumps({"status": report.status, "reason": report.reason[:500]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "CorpusTool",
    "bench_tool",
    "setup_venv",
    "SandboxSpec",
    "ToolReport",
    "load_corpus",
    "main",
    "run_tool",
    "summarize",
    "underlying",
    "verify_vendor",
    "write_report",
]
