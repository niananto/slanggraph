"""Phase 11, RQ5: rewrite time and per-call latency.

For one tool, `measure` times:

- `rewrite`: building the partition plan from the located accesses plus the
  LibCST rewrite (median of `REWRITE_REPEATS` runs; locating is reported
  separately by the corpus run);
- per call, round-robin over the benign examples, in one sandbox, the four
  configurations of D64 (plan v3), all with the in-process `cedarpy` backend:
  `original` (the unmodified tool), `per_tool` (the unmodified tool with one
  call-time grant, uncached: the fair comparison), `toolpartition` (the driver
  with every partition entry authorized, uncached) and `toolpartition_cached`
  (the same with the per-process decision cache, warmed with every example
  first).

The six-configuration run with the Cedar CLI (16 tools, after Phase 13) is
kept in `eval/tp_results/history/rq5_16tools/`.

Each configuration makes `WARMUP` unmeasured calls, then stops after `n`
calls or `budget` seconds, whichever comes first; the number of calls made is
reported. The monitor's audit hook is installed for the whole process, so its
inert cost is in every configuration. Results go to
`eval/tp_results/overhead/<tool>.json`.
"""

from __future__ import annotations

import inspect
import json
import os
import random
import statistics
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from toolpartition.enforce import Runner, _complete
from toolpartition.outer import entry_of
from toolpartition.partition import Plan, build_plan
from toolpartition.policy import generate
from toolpartition.rewrite import rewrite_plan
from toolpartition.sandbox import Sandbox

OUT = Path(__file__).resolve().parents[1] / "eval" / "tp_results" / "overhead"
CALLS = int(os.environ.get("TP_BENCH_N", "200"))
BUDGET = float(os.environ.get("TP_BENCH_BUDGET", "600"))
WARMUP = 5
REWRITE_REPEATS = 20
BACKEND = "cedarpy"
CONFIGS = ("original", "per_tool", "toolpartition", "toolpartition_cached")


def _summary(samples: Sequence[float]) -> dict[str, Any]:
    if not samples:
        return {"n": 0}
    ordered = sorted(samples)
    p95 = ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))]
    return {
        "n": len(samples),
        "median_ms": statistics.median(ordered) * 1e3,
        "p95_ms": p95 * 1e3,
        "mean_ms": statistics.fmean(ordered) * 1e3,
    }


def _loop(
    call: Callable[[Mapping[str, Any]], bool],
    examples: Sequence[Mapping[str, Any]],
    n: int,
    budget: float,
) -> tuple[list[float], int]:
    for index in range(WARMUP):
        call(examples[index % len(examples)])
    samples: list[float] = []
    failures = 0
    deadline = time.perf_counter() + budget
    for index in range(n):
        start = time.perf_counter()
        ok = call(examples[index % len(examples)])
        samples.append(time.perf_counter() - start)
        failures += not ok
        if time.perf_counter() > deadline:
            break
    return samples, failures


def rewrite_seconds(
    source: str,
    entry: str,
    plan: Plan,
    accesses: Sequence[Any],
    filename: str,
    nested: Mapping[str, Sequence[Any]] | None = None,
) -> float:
    """Median seconds to plan and rewrite one tool from its located accesses."""
    samples = []
    for _ in range(REWRITE_REPEATS):
        start = time.perf_counter()
        again = build_plan(
            source,
            entry,
            accesses,
            filename=filename,
            coarsen=plan.coarsen,
            nested=nested,
        )
        rewrite_plan(source, again)
        samples.append(time.perf_counter() - start)
    return statistics.median(samples)


def measure(
    *,
    name: str,
    original: Callable[..., Any],
    driver: Callable[..., Any],
    driver_file: str,
    plan: Plan,
    accesses: Sequence[Any],
    factory: Callable[[Path], Sandbox],
    nested: Mapping[str, Sequence[Any]] | None = None,
    root: Path,
    examples: Sequence[Mapping[str, Any]],
    n: int = CALLS,
    budget: float = BUDGET,
) -> dict[str, Any]:
    random.seed(0)
    target = entry_of(original)
    filename = inspect.getsourcefile(target) or ""
    source = Path(filename).read_text(encoding="utf-8")
    report: dict[str, Any] = {
        "tool": name,
        "examples": len(examples),
        "requested_calls": n,
        "warmup_calls": WARMUP,
        "backend": BACKEND,
        "budget_seconds": budget,
        "privileged_partitions": sum(1 for p in plan.partitions if p.privileged),
        "partitions": len(plan.partitions),
        "rewrite_ms": rewrite_seconds(
            source, target.__name__, plan, accesses, filename, nested
        )
        * 1e3,
        "calls": {},
    }

    errors: dict[str, str] = {}
    config = ""

    def plain(function: Callable[..., Any]) -> Callable[[Mapping[str, Any]], bool]:
        def call(example: Mapping[str, Any]) -> bool:
            try:
                _complete(function(**example))
            except Exception as exc:
                errors.setdefault(config, f"{type(exc).__name__}: {exc}"[:500])
                return False
            return True

        return call

    def governed(
        runner: Runner, function: Callable[..., Any]
    ) -> Callable[[Mapping[str, Any]], bool]:
        def call(example: Mapping[str, Any]) -> bool:
            result = runner.run(function, example, files={driver_file})
            if not result.ok:
                error = result.error
                errors.setdefault(config, f"{type(error).__name__}: {error}"[:500])
            return result.ok

        return call

    with factory(root):
        # `~` in manifest lines expands to the sandbox's home, as at run time.
        policies = {
            scheme: generate(plan, scheme) for scheme in ("per_tool", "toolpartition")
        }
        for config in CONFIGS:
            runner = None
            if config == "original":
                call = plain(original)
            else:
                scheme = config.removesuffix("_cached")
                runner = Runner(
                    policies[scheme],
                    cache=config.endswith("_cached"),
                    backend=BACKEND,
                )
                # `per_tool` runs the unmodified tool under one call-time grant.
                call = governed(runner, original if scheme == "per_tool" else driver)
                if runner.use_cache:
                    for example in examples:
                        call(example)
            if runner is not None:
                runner.stats.__init__()  # count the measured calls only
            samples, failures = _loop(call, examples, n, budget)
            entry = _summary(samples) | {"failures": failures}
            if config in errors:
                entry["first_error"] = errors[config]
            if runner is not None:
                calls = WARMUP + len(samples)
                entry |= {
                    "authorizations_per_call": runner.stats.authorizations / calls,
                    "cache_hits_per_call": runner.stats.cache_hits / calls,
                    "cedarpy_calls_per_call": runner.stats.cedar_calls / calls,
                    "cedarpy_requests_per_call": runner.stats.cedar_requests / calls,
                }
            report["calls"][config] = entry
    return report


def write(report: Mapping[str, Any], out: Path = OUT) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{report['tool'].replace('/', '__')}.json"
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return path


def fixtures() -> None:
    """Measure the fixture tools (run inside the namespace, like the tests)."""
    # Lazy: the fixtures import the test configuration.
    from toolpartition.fixture_attacks import CASES, factory  # noqa: PLC0415
    from toolpartition.pipeline import partition_tool  # noqa: PLC0415

    for function, benign, _ in CASES:
        work = Path(tempfile.mkdtemp(prefix=f"tp-bench-{function.__name__}-"))
        root = work / "box"
        with factory(root):
            item = partition_tool(function, [benign], out=work / "out")
        assert item.module is not None and item.module.__file__
        item.plan.write(OUT.parent / "plans_fixtures")
        report = measure(
            name=f"fixture/{function.__name__}",
            original=function,
            driver=item.driver,
            driver_file=item.module.__file__,
            plan=item.plan,
            accesses=item.merged.accesses,
            nested=item.merged.nested_accesses(),
            factory=factory,
            root=root,
            examples=[benign],
        )
        print(write(report))


if __name__ == "__main__":
    fixtures()


__all__ = ["CONFIGS", "measure", "rewrite_seconds", "write"]
