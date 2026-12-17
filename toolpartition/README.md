# ToolPartition

ToolPartition gives agent tools least privilege by design. It splits a Python
tool into **privilege partitions**, one per resource access. When the tool
enters a partition, Cedar authorizes that partition alone. An audit-hook
monitor then checks every file, network, environment and process access
against the grant of the partition that is running.

The threat model: prompt injection makes the agent call a benign tool with
hostile arguments. Partitioning stops a *privilege-union* attack, where an
argument steers one partition into a resource only another partition may
use. Call-time checks cannot see these attacks, because they only show up at
run time: redirects, URLs taken from responses, and accesses inside a
compromised library.

This branch (`tool-partition`, based on `40e24e978` of the slanggraph fork)
holds the implementation and the full evaluation behind the paper
"ToolPartition: Least-Privilege Agent Tools by Design via Resource-Access
Partitioning".

## How it works

```text
tool source ─► locate ─► partition ─► rewrite ─► policies ─► difftest
               (table + tracer)   (LibCST driver)  (manifest + Cedar)
run time:  driver enters partition k ─► Cedar authorizes k ─► monitor enforces k's grant
```

1. **Locate** (`locate/`) finds every resource access. It looks first in a
   capability table (`captable.yaml`: `open`, `pathlib`, `os`, `shutil`,
   `requests`, `httpx`, `urllib`, `socket`, `aiohttp`, `os.environ`,
   `subprocess`). For calls the table does not cover, a sink tracer records
   them from the benign examples. `merge.py` combines the two results.
2. **Partition** (`partition.py`) makes one partition per access. Accesses with
   the same action and pattern are merged. The partitioner goes into compound
   statements and into helpers or methods (D50). It refuses cuts that would be
   unsafe, such as across `yield`, across `await`, or across `break` and
   `continue`; those code regions are kept together as `mixed` partitions, with
   a reason.
3. **Rewrite** (`rewrite.py`) uses LibCST to extract each partition into its
   own function. A driver keeps the tool's name, signature, decorators and
   docstring, and wraps each partition in
   `with partition(id, inputs=...)`.
4. **Policies** (`policy.py`) generate per-partition manifest lines and Cedar
   permits keyed on `context.partition`. The same accesses also produce the
   `per_tool` and `per_requirement` baselines. Patterns can be a literal prefix
   followed by an unknown rest (D49). A connect whose host comes from data must
   resolve to a global address, and `toolpartition+hosts` also requires the
   host to be on an allowlist (D51).
5. **Runtime and monitor.** `runtime.py` and `enforce.py` authorize a partition
   when it is entered. `monitor.py` holds the audit hook. It checks file paths
   after `realpath`, checks host names at `getaddrinfo`, checks connections
   against the addresses each partition has resolved (which covers every
   redirect hop), and checks environment reads and process launches. Any
   access it cannot attribute is denied.
6. **Difftest** (`difftest.py`) runs the original and the rewritten tool in a
   sandbox with mocked HTTP and compares their return values and access
   traces. If they differ, it coarsens the partitions and tries again.

The fork's security code changes only at the approved touch points. In
`libs/prebuilt/.../security/object_policy.py`, `context.partition` is added
to Cedar requests and to the schema, and the `monitor` enforcement kind is
added.

## Layout

| Path | Contents |
|---|---|
| `toolpartition/` | The package. Its main entry points are `pipeline.py` (locate, partition, rewrite), `enforce.py` (`Runner`), `attacks.py`, `corpus.py`, `overhead.py` and `rq.py`. |
| `toolpartition/tests/` | 203 tests. The fixture tools in `tests/fixtures/` include `fetch_and_notify`, the paper's Fig. 1 example. |
| `toolpartition/NOTES.md` | Reconnaissance, audits and findings for each phase. |
| `toolpartition/DECISIONS.md` | Every design decision, D1–D67. |
| `eval/tp_corpus/` | `source/candidates.yaml` (the H2H-273 candidate list), `tools/*.yaml` (one config per tool: pinned commit, sandbox, benign examples) and `run.sh`. |
| `eval/tp_attacks/` | Hand-written attacks for each tool: variant, partitions i→j, target, arguments, mock hosts and library patch. |
| `eval/tp_baselines/progent/` | Progent policies (`POLICIES.md`, `write_policies.py`). |
| `eval/tp_results/` | `rq1–5.json`, `paper_cases.json`, `cedar_equivalence.json`, `tables/*.tex`, `figures/`, per-tool reports, plans and runs, and `history/` with earlier snapshots. |
| `eval/tp_report/` | The results page: `build.py`, which writes `index.html`. |
| `eval/tp_rq.sh` | Reruns the whole evaluation. |
| `eval/tp_shadow.sh` | Checks that the Cedar CLI and cedarpy make the same decisions. |

The paper's research questions map onto the RQ files as follows:

| Paper | RQ files |
|---|---|
| RQ1 Applicability | `rq2.json` (preservation), `rq4.json` (coverage), `corpus/SUMMARY.json` |
| RQ2 Protection | `rq3.json` (attacks), with `rq1.json` (privilege reduction) as a supporting measure, and `paper_cases.json` |
| RQ3 Cost | `rq5.json` |

## Requirements

- Linux with unprivileged user namespaces (`unshare --user --map-root-user
  --net`). Every tool and test runs in a network namespace with no route out.
  Mock hosts are served on dummy addresses inside it (`netns.sh`).
- Python 3.12, and [`uv`](https://github.com/astral-sh/uv) for the per-tool
  venvs.
- Cedar CLI 4.14.1 as `cedar` on `PATH` (this is the default backend). cedarpy
  4.12.2 is installed in every venv for the optional in-process backend.
- About 7 GB of disk for the per-tool venvs, and about 110 MB for the vendored
  repositories.

The scripts set `TMPDIR=/scratch/.tmp`, and `corpus setup` uses
`UV_CACHE_DIR=/scratch/.cache/uv`. Change these to match your machine.

## Setup

1. Create the fork's venv in `libs/prebuilt/.venv`, as for the rest of the
   repository. Then install the pipeline's own dependencies into it:

   ```bash
   uv pip install --python libs/prebuilt/.venv/bin/python libcst pyyaml respx matplotlib cedarpy==4.12.2
   ```

2. Vendor the corpus repositories. Each tool config names its `repo` and
   `commit`. Clone each repository to
   `eval/tp_corpus/vendor/<owner>__<repo>@<sha12>/` and check out that commit.
   `eval/tp_corpus/PINS.md` lists all 13 repositories with their commits,
   licenses and tools. Then verify the checkouts:

   ```bash
   PYTHONPATH=. eval/tp_corpus/.venv/bin/python -m toolpartition.corpus verify
   ```

3. Build each tool's venv. This needs the network and uses the repository's
   lockfile when it has one; otherwise it resolves dependencies as of the
   commit date. `eval/tp_corpus/.venv` is the host venv for the corpus
   commands: Python 3.12 with the packages in `PIPELINE_REQUIREMENTS` from
   `toolpartition/corpus.py`.

   ```bash
   PYTHONPATH=. eval/tp_corpus/.venv/bin/python -m toolpartition.corpus setup paper-search/download_hal
   ```

4. Vendor Progent at `eval/tp_baselines/progent/vendor`. Use
   `sunblaze-ucb/progent` at `5be7b63` (see `eval/PINS.md`).

## Running

Run the tests in the namespace:

```bash
toolpartition/run_tests.sh
```

Run the fork's security suite, which must stay green:

```bash
cd libs/prebuilt && TMPDIR=/scratch/.tmp LANGGRAPH_TEST_FAST=1 .venv/bin/python -m pytest tests/security -q
```

Run a single corpus tool (partition, difftest, attacks):

```bash
eval/tp_corpus/run.sh paper-search/download_hal
```

Rerun the whole evaluation: fixture attacks, all 50 tools, overhead, then the
RQ files.

```bash
eval/tp_rq.sh
```

Rebuild only the RQ files, tables and figure from the existing results:

```bash
eval/tp_rq.sh --tables-only
```

Rebuild the results page:

```bash
libs/prebuilt/.venv/bin/python eval/tp_report/build.py 203
```

Approximate runtimes:

- the test suite: about 2 minutes;
- the overhead benchmark: about 45 minutes for 47 tools and 4 fixtures.

`run.sh` runs the corpus tools one at a time. Each tool runs in its own
namespace, so several `run.sh` invocations with disjoint tool IDs can run in
parallel. The overhead benchmark is different: run it on its own, without
other load, so the timings are not disturbed. `TP_BENCH_N` (default 200) and `TP_BENCH_BUDGET` (seconds
per configuration) control it. `TP_CEDAR_BACKEND` (`cli`, `cedarpy` or
`shadow`) selects the Cedar backend.

Lint and type checks:

```bash
libs/prebuilt/.venv/bin/ruff format toolpartition
```

```bash
libs/prebuilt/.venv/bin/ruff check --config libs/prebuilt/pyproject.toml toolpartition
```

```bash
libs/prebuilt/.venv/bin/ty check --python libs/prebuilt/.venv toolpartition
```

## Known limitations

- **Child processes** are checked only when they start. Whatever `pip`, `git`
  or `docker compose` does after that is not monitored, so attacks that act
  only inside a child process were not run (D64, D66).
- **Wide patterns.** Many unblocked attacks target a partition whose pattern is
  `*`, or whose pattern is the URL argument itself. Partitioning cannot narrow
  those; the host allowlist (`toolpartition+hosts`) narrows some of them, at
  the cost of 12 false denials: the allowlist is leave-one-out, so a host
  that only one benign example uses is denied for that example (D56, D68).
- **`@host` aimed at another partition's host on the same provider** (Gmail and
  Drive to a different Google host) is not blocked.
- **`super()` in a method that has to be moved out** makes the rewrite fail.
- **Single-statement partitions.** A statement that cannot be split keeps the
  union of its accesses. In `update_drive_file`, for example, the source read
  is `*`, and Progent blocks that tool's traversal attack while ToolPartition
  does not.
- **Upstream bug.** `download_citeseerx` never imports `os`, so its benign
  examples fail on the original code as well.
- **The evaluation runs against mocks.** No real network, credentials or paid
  APIs are used. The open redirects used by the redirect attacks are modelled,
  and each attack's `note` says what is assumed.
- **Commit history.** The commits on this branch are grouped by phase and dated
  by phase, but each file is committed in its final form. Only the last commit
  has been tested.
