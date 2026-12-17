# ToolPartition Phase 0 notes

Branch `tool-partition`, forked from `40e24e978` (see `DECISIONS.md`, D1).
Paths are relative to the repository root. `security/` means
`libs/prebuilt/langgraph/prebuilt/security/`.

## Q1. Mediators and Cedar requests

**Cedar runs once per tool call, not once per access.** The fork authorizes a
call by expanding its manifest into concrete grant lines, asking Cedar about
each line, and freezing the survivors into an `ObjectGrant`. Enforcement
later compares accesses against that frozen grant; it never builds a new Cedar
request.

| Step | Where |
| --- | --- |
| Entry point: `cedar_security(tool, policy=..., manifest=..., classes=..., dispatcher=...)` | `security/object_policy.py:1175` |
| Manifest lines bound to the call's arguments and normalized | `SecurityManifest.expand`, `security/object_policy.py:322` |
| One grant line per surviving rule | `ObjectGrantLine`, `security/object_policy.py:394`; `ObjectGrant`, `:429` |
| Cedar evaluation of every candidate line (owner, principal/share, MAC forbids) | `CedarObjectAuthorizer.authorize`, `security/object_policy.py:551` |
| Per-line Cedar request: principal, action `CLASS::OP`, resource, context | `_request`, `security/object_policy.py:1566` |
| **`context.tool` is set here** (with `context.requirement`) | `security/object_policy.py:1577-1580` |
| Generated owner ceiling also keys on `context.tool` | `_trusted_tool_owner_policy`, `security/object_policy.py:1620-1640` |
| Global MAC forbids added to every evaluation | `runtime_mac_forbids`, `security/mac.py:111`; used at `security/object_policy.py:565` |
| Cedar is the CLI, not Python bindings (`cedar`, found on `PATH`) | `executable="cedar"`, `security/object_policy.py:514`, `:1183`; `_resolve_executable`, `:1797` |

What then enforces the grant depends on the route:

| Route | What checks each access | Where |
| --- | --- | --- |
| In-process trusted tool (no `dispatcher`) | Only framework terminals. `inprocess.read_text` checks the active grant on each read. **Plain `open`, `requests`, `subprocess` and `os.environ` are not checked at all**; admission rejects tools that use them. | `security/inprocess.py:35` (check at `:39-47`); grant installed in a `ContextVar` by `_TrustedInProcessDispatcher.invoke`, `security/object_policy.py:1082` (async `:1108`) |
| Isolated Linux worker (`dispatcher=...`) | Landlock filesystem rules built from the grant, applied before the tool runs | `security/_object_landlock.py:198` (`lower`), `:264` (`activate`); core `fs` class becomes `read write truncate` with `enforced_by kernel`, `security/object_policy.py:1247` |
| Framework objects (records, SQLite) | Object mediators | `security/mediators/objects.py:55` (`local_resources`), `security/mediators/sqlite.py` |

**No module intercepts file, network, environment or process operations of
plain Python code while it runs.** No branch installs a runtime audit hook
(`addaudithook` appears only in recorders, Q4).

## Q2. Policy format, actions, attributes, schema

- **Schema:** generated per manifest, not a file in the repo.
  `ObjectClassRegistry.cedar_schema`, `security/object_policy.py:242`.
  Namespace `slangGraph`; entity type = class name + object kind, capitalized
  (`fs`/`path` gives `FsPath`).
- **Principal and tool:** `User { roles: Set<String> }`,
  `Tool { owner: String }`.
- **Resource attributes:** always `selector: String`, plus one string per name
  in the class's `attrs`.
- **Context for resource actions:** `{ tool: Tool, requirement: String }`.
  `Action::"call"` has an empty context.
- **Action ids in use:**

| Action | Defined by |
| --- | --- |
| `call` | built in |
| `fs::read` | core class for in-process tools, `security/object_policy.py:139` |
| `fs::read`, `fs::write`, `fs::truncate` | core class with a dispatcher (kernel), `security/object_policy.py:1247` |
| `pump::inspect/start/stop/set_flow/calibrate` | `workspace/05_custom_resource/demo.py` |
| `db::select`, `secret::read` | `docs/security/manifests.md` examples |
| `db_record::read/write/delete` | `workspace/06_database/demo.py` |
| `internet::connect` | `workspace/09_no_internet/demo.py:38` (vocabulary only; no network adapter exists) |

The plan's `fs::delete`, `net::connect`, `env::read` and `proc::exec` **do not
exist yet**. They must be declared as classes, and each class needs a
registered enforcer for its `enforced_by` kind, or authorization fails closed
(`require_enforceable`, `security/object_policy.py:212`).

Manifest patterns are literal text plus `@{arg}`: no globs
(`docs/security/manifests.md`, "Object patterns and argument binding"). The
plan's prefix patterns (`/srv/app/docs/*`) therefore belong in Cedar
(`resource.selector like "/srv/app/docs/*"`), while the manifest line stays
`fs read /srv/app/docs/@{name}`.

## Q3. Resolved resources

- **Files: yes at call time, partly at access time.**
  - The `fs.realpath` normalizer resolves `..` and symlinks (`strict=True`)
    before Cedar sees the path: `_fs_realpath`,
    `security/object_policy.py:1715`. So a traversal argument is checked as
    its real target.
  - `inprocess.read_text` resolves again when it reads
    (`security/inprocess.py:40`).
  - Landlock checks the real file object on every access in the worker.
  - Plain `open()` in an in-process tool is not checked (Q1).
- **Network: no.** There is no host-level network check anywhere.
  - Profile `net` lines are TCP ports only (`security/profile.py:128`,
    lowered at `security/enforcement.py:294`), matching Landlock's network
    support.
  - `workspace/09_no_internet/demo.py:34-36` says it directly: no internet
    mediator is installed.
  - So redirects are not seen. **Phase 5 must build the network check**,
    including each redirect hop.

## Q4. Recorder

Not on this branch. Two copies exist on other branches:

| Branch | File | Hook | Env shim | Entry |
| --- | --- | --- | --- | --- |
| `wip-policy-inference` | `security/inference/trace.py` | `:196` (`_audit` `:119`, events `_translate` `:128-190`) | `_EnvironmentShim`, `:200` | `record_run`, `:315` |
| `wip-taint-manifest` | `security/taint_manifest/runs.py` | `:184`; denies net/proc with `RunDenied` (`:36`) | none | `record_run`, `:197`; value matching `match_arguments`, `:223` |

Events covered by `trace.py`: `open`, `os.remove`, `os.rmdir`,
`shutil.rmtree`, `socket.getaddrinfo`, `socket.connect`, `subprocess.Popen`,
`os.system`, `os.exec`, `os.posix_spawn`, `os.spawn`. Neither recorder
attributes an event to a source line; the plan's frame walk (Phase 2c) is new.

## Q5. Tests and Python

- Python 3.12.3 (`libs/prebuilt/.venv`).
- Full suite: `cd libs/prebuilt && make test` (starts services, then
  `uv run pytest`). Quicker: `make test-fast`.
- Used in this fork for security tests:
  `cd libs/prebuilt && TMPDIR=/scratch/.tmp LANGGRAPH_TEST_FAST=1 .venv/bin/python -m pytest tests/security -q`.
- Lint and format: `make lint`, `make format` (ruff and ty).
- Plan dependencies not installed in the venv: `libcst`, `respx`,
  `matplotlib`. `pyyaml` 6.0.3 is installed. Cedar CLI 4.14.1 is at
  `/scratch/.cargo/bin/cedar`.

## Consequences for the plan

1. **Each partition is authorized as a child tool call** (`DECISIONS.md`,
   D2). There is no per-access Cedar request to extend, but splitting the tool
   gives one Cedar run per partition, which fits the fork's model:
   - each partition gets its own manifest lines and its own frozen grant;
   - `partition: String` joins `tool` in the request context in `_request`
     (`security/object_policy.py:1577`);
   - a partition is authorized **when the driver enters it**, not when the
     parent tool is called. A later partition's resource can depend on an
     earlier partition's output (`p{k}__var`), which only exists then.

   Because the file normalizer resolves `..` and symlinks before Cedar sees
   the path, this alone blocks traversal, symlink and formatting attacks on
   files. Cost: the fork runs Cedar through the CLI, so each partition adds
   one `cedar` process per call. RQ5 has to report this.
2. **A runtime monitor covers what call-time checks can't** (`DECISIONS.md`,
   D3, approved). Argument-bound hosts (`httpx.get(url)`) and redirect hops
   are only known while the tool runs.
   - Landlock can't follow partitions in one process: its rules can only get
     tighter. A separate worker per partition would work, at the cost of a
     process start and passing live values between processes.
   - For v1: an in-process audit hook checks each event against the active
     partition's grant lines. This fits the threat model, since tool code is
     trusted and only arguments are hostile.
3. **Network enforcement is new work** (Q3). The closest existing code is
   `fetch_url` on `wip-policy-inference` (commit `6c579bf0b`,
   `security/inprocess.py`): a framework function that follows redirects by
   hand and requires every hop's exact URL in the grant (`request get url`).
   It covers only tools that call `fetch_url`, not `requests` or `httpx`.
4. **Code from other branches is audited before use** (`DECISIONS.md`, D4).
   The `wip-policy-inference` parts are audited below; the decision is to
   port them with fixes, not rebase (D10). `taint_manifest/static.py` on
   `wip-taint-manifest` is not audited and not planned for use.
5. **Progent is already pinned.** `eval/PINS.md:11` pins
   `sunblaze-ucb/progent` at `5be7b63`, and `eval/adapters/progent_style.py`
   wraps its released `secagent.check_tool_call`. Phase 10 can reuse both,
   after the same audit.
6. **`eval/` already exists** as the kernel-enforced design's evaluation
   artifact (`eval/README.md`). The plan's `eval/corpus`, `eval/attacks` and
   `eval/baselines` would sit beside it.

## Audit of `wip-policy-inference` (D4, D9, D10)

Commits `6c579bf0b` (in-process `fetch_url`) and `d114b1f23` (inference
engine), both on `40e24e978`. Paths below are on that branch, under
`security/inference/` unless stated. Findings marked *probe* were confirmed by
running a script under the prebuilt venv's Python 3.12.3 with an audit hook
installed.

### `trace.py`: audit-hook recorder (357 lines)

What it does: one process-wide `sys.addaudithook`, active only while a
`ContextVar` holds an event list. It translates `open`, deletes, DNS and
connect, `subprocess`/`os.exec`/`os.spawn`, `ctypes.dlopen` and `exec` into
`(class, operation, value)` events. It patches `os._Environ.__getitem__` to
see environment reads.

| # | Finding | Where | Effect as a recorder | Effect as a mediator |
| --- | --- | --- | --- | --- |
| T1 | Every exception inside the translation is swallowed | `_audit`, `:119-125` | Events silently lost | Fails open |
| T2 | Any path ending `.py .pyc .pyi .so .pth .pyd`, and any path under `sys.prefix`, the stdlib, site-packages or the security package, is dropped as noise | `_is_noise`, `:114-116`; `static.is_library_path` | A tool reading `settings.py` is not recorded | **Bypass**: an argument such as `../../evil.pth` or a write into site-packages is never checked |
| T3 | Not translated: `os.rename` (also `os.replace`), `os.symlink`, `os.link`, `os.truncate`, `os.chmod`, `os.chown`, `os.mkdir`, `os.listdir`, `os.scandir`, `os.utime` | `_translate`, `:128-188` | *probe*: these events fire and are dropped | Writes by rename, link and truncate pass unchecked |
| T4 | Paths kept as given: relative paths are not resolved against the working directory, `dir_fd` is absent from the `open` event, and no realpath is taken | `:133` | Patterns depend on the working directory | Must resolve like `_fs_realpath` before checking, or a traversal argument escapes |
| T5 | The recording `ContextVar` is not inherited by `threading.Thread` | `:88` | *probe*: an `open` in a child thread is not recorded | **Bypass** for tools that start threads; the module docstring admits it |
| T6 | `exec` of code from `<string>` is recorded as `* *` | `:184-188` | *probe*: one `namedtuple` and one `@dataclass` give four such events, turning the run's ceiling into a wildcard | Would deny ordinary tools |
| T7 | A `connect` to an IP is dropped if *any* resolved host in the run used the same port; the IP is never compared with what the host resolved to | `_without_resolved_connects`, `:292-312` | Raw IP connects can vanish from the record | **Bypass**: after one granted lookup on 443, `connect(("10.0.0.5", 443))` would pass. The audit hook cannot see `getaddrinfo` results, so this needs a different design |
| T8 | With `shell=True` the event's executable is `/bin/sh`; the real program is inside the `-c` string. Program names are not resolved through `PATH` | `:165-177` | *probe* | `proc::exec /bin/sh` grants every program |
| T9 | Environment reads by libraries (proxy variables, `SSL_CERT_FILE`) are attributed to the tool. `os.environb` and `os.environ._data` are not seen | `_EnvironmentShim`, `:200-225` | Noise lines | False denials unless reads are attributed to the tool's own frames |
| T10 | No source attribution: events carry an origin string, not a file, line and column | `TraceEvent`, `:41` | Phase 2c needs sites | Mediator errors cannot name the partition's statement |
| T11 | Terminal shims and `_fetch_url` performer exist only for the in-process terminals | `:228-289` | Not relevant here | Not relevant here |

**Verdict:** do not import. Port the event table and the environment-shim
technique into `locate/tracer.py` (recorder) and the Phase 5 mediator. Fix
T1–T7 and T10 there; handle T8 by treating `shell=True` as `proc::exec
/bin/sh` plus an `UNKNOWN` access; handle T9 by the frame walk.

### `static.py`: AST capability pass (602 lines)

What it does: walks the tool function's AST, resolves global names against
the live module, constant-propagates resource arguments into parts (`lit`,
`arg`, `any`), maps calls through a sink table, and follows the author's own
helper functions.

| # | Finding | Where | Effect |
| --- | --- | --- | --- |
| S1 | Flow-insensitive `ast.walk` over the whole body, including nested functions; locations are `file:line` with no column or enclosing statement | `run`, `:207-233`; `_location`, `:266` | Fine as a ceiling, but ToolPartition needs `site` with a column and the statement that holds each access |
| S2 | Value propagation is conservative: a name assigned more than once, a reassigned parameter, a loop variable, a tuple-unpack target, a closure variable all become `any` | `_collect_assignments`, `:235-262`; `_value`, `:301-352` | **Reusable** as is |
| S3 | Sink table misses: methods on client objects (`httpx.Client().get`, `requests.Session().get`, `socket.socket().connect`); `Path.open/unlink/rmdir/mkdir/touch/rename` unless the receiver is visibly a `Path`; `os.rename/replace/mkdir/makedirs/symlink`, `os.open`; `shutil.copy*/move`; `asyncio.create_subprocess_*`, `os.spawn*`, `os.posix_spawn`; `aiohttp`; `urllib.request.Request` objects; `os.environ.copy()` and iteration. `getattr` is not treated as dynamic | `_sinks`, `:578-602`; `_PATH_ONLY_METHODS`, `:92` | Under-approximation: missed accesses would leave a statement in an unprivileged partition |
| S4 | Anything under `sys.prefix` counts as library code | `is_library_path`, `:111-113` | A corpus tool installed into the venv has none of its own helpers followed. Tool roots must be given explicitly |
| S5 | `os.path.join(root, arg)` gives `root/@{arg}`, but an absolute argument resets the join | `_join`, `:500-505` | The pattern is only a ceiling; Cedar checks the resolved path, so enforcement stays correct. The paper's pattern description must say so |
| S6 | Helpers are followed only for bare-name calls, not `module.helper(x)` or methods | `_call`, `:404-422` | More under-approximation |
| S7 | Reading globals imports the tool's module | `_global`, `:280` | Corpus tools are imported only in the sandbox (plan guardrail) |
| S8 | Depends on `_model.py` parts, `inprocess._TERMINALS` and `client_binding` | imports, `:43-58` | Port without these |

**Verdict:** do not import. Port `_collect_assignments`, `_value`, `_join`,
`_open_operations` and `_command` into `locate/static.py`, emitting
`ResourceAccess` with column and statement. Replace the hard-coded table with
`captable.yaml`, covering S3. Fix S1, S4 and S6.

### `fetch_url` and the `request` class (`6c579bf0b`)

| # | Finding | Where |
| --- | --- | --- |
| F1 | Sound core: every hop is checked before it is requested, the canonical URL is the one sent, `trust_env=False`, credentials and fragments rejected or stripped | `inprocess.py`, `_granted_url` and `fetch_url`; `object_policy.py`, `_request_url` |
| F2 | Grants are exact-URL equality; ToolPartition grants `net::connect` per host (D5) | `_granted_url` |
| F3 | Covers only tools that call `fetch_url`; `requests` and `httpx` stay unmediated | — |
| F4 | Adds `request` to `_TRUSTED_TOOL_CORE_CLASSES` and widens the unbound-grant exemption in `mediators/objects.py`: a change to core mediator behaviour, which the plan says to ask about first | `object_policy.py:148`; `mediators/objects.py:28, :139` |
| F5 | No response-size limit | `fetch_url` |

**Verdict:** do not import. An audit hook on `socket.getaddrinfo` and
`socket.connect` checks every hop's host whatever library makes it, which
covers redirects without `fetch_url`. Reuse `_request_url`'s use of `ada_url`
to canonicalize hosts and reject credentials. `ada_url` and `httpx` are
already installed in `libs/prebuilt/.venv` (the venv is shared across
branches), though `40e24e978` does not declare them.

### `taint_manifest/static.py` (`wip-taint-manifest`, 837 lines)

Audited for Phase 2b (plan v2). Better base than `inference/static.py`: it
parses source without importing it (fixes S7), is flow-sensitive with branch
merging, follows `.format`, `Path /`, `joinpath`, import aliases, helpers to
depth 3, and treats `getattr` as dynamic.

| # | Finding | Effect | Fixed in `locate/static.py` |
| --- | --- | --- | --- |
| TS1 | Sinks carry a line only; a sink inside a helper carries the helper's line | Partitioning needs the statement in the entry function | `Located.anchor`, site with column |
| TS2 | Methods on HTTP clients, sessions and sockets fall through to "transform" | Missed network accesses | Receiver types (`client`, `socket`, `path`) from `captable.yaml` |
| TS3 | Missing sinks: `os.rename/replace/mkdir/makedirs/symlink`, `os.open`, `shutil` copies and moves, `os.exec*/spawn*/posix_spawn`, asyncio processes | Missed accesses | Added to the table |
| TS4 | A value read from a resource loses which arguments steered it | Phase 9 cannot see derived steering | Each value tracks `refs` and transitive `args` |
| TS5 | `getattr(x, "literal")` counted as dynamic code | False `UNKNOWN` | Literal names are attribute reads |
| TS6 | A module constant assigned twice keeps the last value | Wrong literal | Treated as unknown |
| TS7 | Relative imports are ignored, so helpers in sibling modules are not followed | Under-approximation; the tracer covers it | Not fixed (documented) |

## Phase 1–6 findings (2026-12-07)

- **The authorizer must run unmonitored.** Inside a monitored run, the fork's
  `CedarObjectAuthorizer` writes temp files and spawns `cedar`; the monitor
  denied them. `monitor.suspended()` wraps authorization.
- **Cedar cost.** Uncached, a one-line partition costs about 6 Cedar
  processes; `share_doc` under `per_tool` costs 12. The cache brings a loop
  of 4 iterations over 2 partitions from 8 authorizations to 2
  (`test_loop_partition_uses_the_decision_cache`).
- **`collections.abc` names itself so.** `_collections_abc` sets
  `__name__ = "collections.abc"`; frame attribution must list both names.
- **`sys._getframe` raises an audit event**; hooks must skip `sys.*` events
  or they recurse.
- **Known limits of the monitor (to report):**
  - a connection pooled by a client object shared across partitions sends
    later requests without a new lookup or connect, so it is not rechecked;
    the partitioner does not yet coarsen partitions that share a client;
  - `os.open(..., dir_fd=)` outside `rmtree` resolves against the working
    directory, since the `open` event omits `dir_fd`;
  - child processes are checked at launch only;
  - lookups made by asyncio in executor threads have no partition context,
    so the later connect is denied (fail closed); async tools are one
    `mixed` partition anyway;
  - `shell=True` and `os.system` are checked as `/bin/sh`.
- **Derived resources.** `derived_fetch`'s URL has static pattern `*`, so
  ToolPartition binds the exact host at entry but cannot refuse a hostile
  one. A derived attack is only blockable when the derived resource has a
  literal part (for example `~/cache/@{p1__id}.json`). Phase 9 fixtures
  need that shape.

## Self-review of Phases 1–6 (2026-12-08)

Bugs found and fixed, each with a regression test:

| # | Bug | Effect | Fix |
| --- | --- | --- | --- |
| R1 | The locator inlines a variable (`path`) into its pattern (`~/docs/@{arg__name}`), but the partition reads `path`, not `name`; the driver did not pass `arg__name` for binding | Rewrite error, or a traversal through the variable going unchecked if it had slipped through | Binding inputs come from the patterns themselves, separately from the function parameters (`guarded` fixture) |
| R2 | The rewriter numbered partitions in tree order (`try` handlers last), the partitioner in source order | Wrong `p{k}` labels inside a descended `try` | Units sorted by source span; one shared name walker (`toolpartition/names.py`) |
| R3 | The decision cache key omitted principal and roles | Alice's ALLOW reused for Bob | Caller in the key (`test_decision_cache_is_per_principal`) |
| R4 | `is_import` allowed any read with an import frame anywhere on the stack | Reads by module code during a lazy import went unchecked | Only the immediate caller counts |
| R5 | `sqlite3.connect`, `socket.sendto`/`sendmsg`, `socket.gethostbyname` not translated | File and UDP accesses unchecked | Translated; the sandbox guard also covers UDP |
| R6 | Differential testing compared request bodies only | A rewrite sending a stale `Authorization` header passed | Headers compared |
| R7 | Differential testing imported the rewrite outside the sandbox and used a new root per run | Corpus module code would run unsandboxed; import-time paths differ | Fixed root, wiped per run; imports inside the sandbox |
| R8 | Pooled connections across partitions | Later partitions' requests unchecked | D26 |

## Phases 7–8, first 10 corpus tools (2026-12-08)

- Differential testing (Phase 7): fixtures preserved; a deliberately broken
  rewrite (stale token copied out of partition 1) is caught by the request
  comparison once headers are compared; the coarsening retries are exercised.
- Corpus (Phase 8): the user's H2H-273 candidates. First 10 in
  `eval/tp_corpus/tools/`, pins in `eval/tp_corpus/PINS.md`, per-tool results
  in `eval/tp_results/corpus/`, plans in `eval/tp_results/plans/`, tracer-only
  APIs in `eval/tp_results/tracer_learned_apis.csv`. Rerun:
  `eval/tp_corpus/run.sh` (venvs first: `python -m toolpartition.corpus setup ID`).
- All 10 preserved; 51 partitions, 22 privileged; 9 `mixed_helper` and 1
  `one_statement`; 27 accesses from the table, 20 from the tracer only.
- Harness caveats found while onboarding:
  - module-level clients survive between sandboxes in one process (strava's
    cached token and keep-alive connection); the strava tool file works around
    it (`expires_at: 1`, `Connection: close`);
  - `uml-mcp` names output files with one-second timestamps, so a run that
    crosses a second boundary can mismatch (seen once as `coarsened`, then
    `preserved`);
  - lucidity's `os.chdir` and `os.path.exists` are not accesses in the
    vocabulary (D5), so its candidate entry lists more accesses than we count.

## Phase 9, first pass (2026-12-08)

- `toolpartition/attacks.py`: generated traversal, symlink and redirect
  attacks; hand-written attacks from `eval/tp_attacks/<slug>.yaml`; schemes
  `none`, `per_tool`, `per_requirement`, `toolpartition`; oracle by partition
  label (D32). Fixture results match the plan's expected columns:
  traversal and symlink blocked by `per_requirement` and `toolpartition`;
  redirect (sync and async) and derived blocked by `toolpartition` only.
- First 10 corpus tools: no privilege-union attack can be generated. The
  steerable accesses either take the whole path from the argument (pattern
  `*`, so every file is inside the partition's own pattern: blur, crop) or
  keep a fixed host (dune). The user's Tier A notes for git-ingest,
  lucidity and reaper describe over-privilege (files outside every grant,
  such as `~/.ssh`), which ToolPartition does not claim to stop.
- No false denials: 43 benign runs × 4 schemes.
- Fixes found by the suite: the certificate cache lived inside a sandbox
  root and was wiped with it; example arguments may be lists.
- The plan's headline variants are in tools not yet onboarded:
  google_workspace (argument URLs fetched with redirects), paper-search
  (response-derived PDF hosts), gemini-image (LLM-named output paths).

## Phase 10: Progent (2026-12-08)

- Fixture attacks, blocked of 11 under each scheme: none 0, per_tool 0,
  per_requirement 6, progent_basic 2, progent_expert 5, toolpartition 11,
  progent_expert+toolpartition 11.
- Progent basic misses relative traversal: `re.match` anchors at the start
  only, so the name rule matches the leading `..`. Expert blocks traversal.
- Neither strength sees a clean symlink name, an open redirect on an allowed
  host, or a clean index file whose contents steer the next read (derived).
- Corpus: still no generated privilege-union attacks (Phase 9); no false
  denials under any of the seven schemes after free-text and mixed-form
  arguments got their own rules.

## Phase 11: research questions (2026-12-08)

- `python -m toolpartition.rq` writes `rq1–5.json`, `tables/*.tex` and
  `figures/reduction_cdf.pdf` under `eval/tp_results/`; `eval/tp_rq.sh`
  reruns everything first (D37). Corpus and fixtures stay separate (D40).
- RQ1 (corpus, 47 accesses): mean reduction 0.26, median 0.20; 23 accesses
  get none: 19 sit in a `mixed` partition holding the tool's whole union
  (`mixed_helper` in lucidity, git_read_important_files and
  python-interpreter; uml's `one_statement`), and 4 are in tools with a
  single grant (reaper, strava). 21 accesses use a `*` pattern, counted as
  one grant (D38).
- RQ2: 10/10 preserved at level 0; cuts kept whole: `mixed_helper` 7,
  `one_statement` 1.
- RQ3: corpus 0 attacks; fixtures 11 (see Phase 10). No `library` or
  `formatting` attacks are generated yet, and the end-to-end injection runs
  are not implemented (open item).
- RQ4: 47 accesses, 27 by the table, 20 by the tracer only, 0 unknown.
- RQ5 bug found while measuring: generating the policy outside the sandbox
  expanded `~` to the real home, so every file partition was denied. The
  attack suite already generated it inside; the benchmark now does too.
- `ruff format` rewrote the golden snapshot (a `.py` file); renamed to
  `.py.snap` and regenerated from the rewriter (D41).

## Tier A onboarding (2026-12-08)

- Added paper-search download_hal, read_hal_paper, download_semantic and
  download_zenodo (14 corpus tools), and hand-written attacks for those plus
  reaper (derived) and git_read_important_files (traversal), from the
  candidate list (D47). All 14 tools preserved at level 0, no false denials
  in 54 benign runs per scheme.
- The pipeline had to learn methods (D42): every paper-search tool is a
  one-line delegation to a searcher method, and the accesses sit behind
  `self.session`, `self.BASE_URL` and `self._helper(...)`.
- Corpus attacks, blocked of 6 (per scheme): ToolPartition 1, every other
  scheme 0.
  - download_hal redirect (paper_id `../cas/login?service=...`, modelled
    open redirect on HAL): only ToolPartition blocks it; the HEAD's partition
    holds HAL's hosts, while the call-time union holds the GET's
    response-derived URL as `*`.
  - read_hal_paper, the same redirect: not blocked. read_paper reaches the
    HEAD through `self.download_pdf`, kept whole as one `mixed` partition.
  - Zenodo and Semantic Scholar `derived_unbounded` (record names an attacker
    or internal host; Zenodo sends its Bearer token): no scheme blocks them.
    ToolPartition binds `@{p_k__pdf_url}` to whatever the record says.
  - reaper derived (project FILE `../../.ssh/id_rsa`) and git-ingest traversal
    (absolute file_paths entry): no scheme blocks them; both read partitions
    have `*` patterns (a loop variable over a list, a path read from a file).
- What would change these results: a pattern with a literal prefix and an
  unknown rest (`@{p1__repo_path}/*`, `{project dir}/*`) instead of `*`; host
  allowlists intersected with derived URLs (plan §6, "intersection with an
  existing tool policy"); partitioning inside helpers.
- Fixes: bound methods accepted as tools; mock replies in attacks can carry
  headers (`Connection: close`, or a long-lived session reuses an earlier
  sandbox's connection and the attack is `not_reached`); list arguments get
  `{home}` expanded; call-time checks bind defaults (D44); random User-Agent
  seeded in the Semantic getter; uml-mcp's timestamped file names made a
  differential test flaky (D30 update); difftest mismatches are now kept in
  the report's warnings.

## Plan v3, Phase 12: closing the three design gaps (2026-12-11)

Decisions D48–D56. Corpus of 14 tools rerun after each step; the v2 RQ files
are kept in `eval/tp_results/history/v2_14tools/` for before/after.

- **12b prefix patterns (D49).** The locator keeps the known directory of a
  path whose rest is unknown (`@{arg__root}/*`, `/srv/data/*`); partitioning
  keeps a prefix when a path uses a value its own partition assigns (the
  loop variable of git-ingest gives `@{p1__repo_path}/*`); traced paths that
  all lie under a path argument (or its directory, `@{arg__project_path}/../*`)
  narrow a `*`. The monitor checks real paths against the prefix. reaper's
  derived read and git-ingest's absolute `file_paths` entry are blocked; the
  call-time baselines also block reaper, since its prefix is argument-bound.
- **12a helpers (D50, D54).** `mixed_helper` cuts went from 9 to 1 (git
  directory_structure: a recursive tree walk, kept whole). One of the 9 was
  misnamed: imagesorcery blur's statement makes two accesses through a library
  call in the tool itself; a tool defined in a factory has a qualified name
  (`register_tool.<locals>.blur`), which was compared with the bare entry
  name. It is now `one_statement`. read_hal_paper's redirect is blocked: its HEAD now runs
  in `_resolve_pdf_url`'s own partition. `one_statement` cuts rose from 1 to 9:
  single statements with several grants inside helpers (GitPython's
  `clone_from`) plus the blur one above.
  Found on the way: `return a, b` was spread into a partition's result tuple
  (rewriter bug, fixed); a git example that repeats a repository was added so
  the cached-clone branch is traced.
- **12d addresses (D55).** Mock hosts on `11.10/16` (global), `10.200/16`
  (`*.internal`) and `169.254.169.254` (`metadata.internal`); results identical
  to before except a temporary directory name; ENETUNREACH still holds.
- **12c derived hosts (D51, D56).** A derived host must resolve to a global
  address: the Semantic Scholar SSRF to `metadata.internal` is blocked by
  `toolpartition`. `toolpartition+hosts` also blocks the Zenodo token leak to
  `attacker.example`, at the cost of 2 false denials in 5 benign Semantic
  Scholar runs (each paper's PDF is on a host no other example used). The
  oracle now ignores a host lookup whose connect was denied.

Corpus attacks blocked (of 6): ToolPartition 1 → 5, `toolpartition+hosts` 6,
per_tool and per_requirement 0 → 1 (reaper, thanks to the prefix), Progent 0.
RQ1 corpus mean reduction 0.36 → 0.58 (72 accesses; `*` 25 → 9, prefixes 6).
All 14 tools preserved at level 0; 196 tests pass.

## Plan v3, Phase 15a–15b (2026-12-12)

- Fixture `fetch_and_notify` (paper Fig. 1): P1 urlopen fetch, P2 cache write,
  P3 contacts read, P4 none, P5 mail POST, P6 none. Six attacks: two generated
  redirects to the mail API, `file_url` (`file://` and `file://localhost/`),
  and two `library` attacks through a patched `urllib.request.OpenerDirector.open`.
  Extra schemes `coarse` and `coarse+toolpartition` (D59).
- `file_url` is denied at authorization by every scheme that binds
  `report_url` (no host in a `file:` URL under WHATWG parsing); only `none` and
  `coarse` let it through.
- `library` (D58): 7 runs, 6 tools, 3 libraries (urllib, requests, GitPython).
  Every call-time scheme, Progent included, lets them through; every
  partitioned scheme blocks them. `send_gmail_message` (httpx) follows with
  Phase 14.
- RQ3 now: corpus 11 attacks, ToolPartition blocks 10, TP+H 11, per_tool and
  per_requirement 1, Progent 0; fixtures 17 attacks, ToolPartition 17. False
  denials unchanged (TP+H 2). `rq3.json` says `delivery: direct` (D57).
- Fixed: a call-time denial of the per-tool unit (named `""`) was not counted
  as a false denial; the rerun of all 14 tools found none hidden.

## Plan v3, Phase 14 step 1 (2026-12-12)

- `send_gmail_message` (google_workspace_mcp) and gemini-image
  `transform_image_from_file` onboarded; 16 tools, all preserved at level 0.
- Gmail's auth decorator is partition p0 (D60); the fixes it needed are D61.
- Attacks: Gmail 4 (token as attachment, open redirect to the Gmail API,
  two httpx library attacks), gemini 1 (derived save path). ToolPartition
  blocks only the httpx attack that starts the browser program: the attachment
  path pattern is `*`, the redirect lands on a global host the code names,
  and gemini's save shares a partition with the viewer's write.
- Corpus totals: 16 attacks; ToolPartition 11, TP+H 12, per_tool and
  per_requirement 1, progent_expert 1; false denials TP+H 2.
- RQ4 now counts the plans' accesses (95, as RQ1); the tool-level merge
  (83) is kept as `located_tool_level`.

## Plan v3, Phase 13 and RQ5 (2026-12-12)

- Decision equivalence (D63): 1,468 authorizations, 0 differences.
- RQ5 rerun after Phases 12–14 step 1 (16 tools, 4 fixtures, 1000 calls per
  configuration). Median of tool medians: original 3.6 ms, CLI uncached 76.3,
  CLI cached 5.1, cedarpy uncached 8.0, cedarpy cached 5.1. Cedar CLI
  processes per uncached call: 6–66; cedarpy batch calls: 4–39.

## Phase 14 to 50 tools, Phase 15c, Phase 17 (2026-12-13)

Decisions D64–D66.

- **Corpus:** 50 tools (47 preserved at level 0; download_base and read_base_paper fail at rewrite, `super()` in a
  hoisted method; imagesorcery/find is `failed_setup`, it needs downloads). All 36 licensed tools with a redirect or
  derived candidate are in the corpus. The 9 others: docker-mcp deploy-compose, image-gen-server, imagesorcery
  resize/overlay/fill, run_python_file, download_arxiv, read_arxiv_paper, generate_uml_image. Three helper agents
  onboarded paper-search, Workspace and gemini/interpreter/imagesorcery tools in parallel (config files only).
- **Fixes (D65):** merge no longer lets a thread-offloaded event confirm a helper's table access; `_descend_helpers`
  keeps every access no nested partition holds; Progent relative ids without a shared directory; difftest decodes
  Gmail drafts' nested MIME; venv setup pins unpinned `requirements.txt` by commit date and installs cedarpy.
- **Phase 15c:** 7 formatting runs on 7 tools, all 8 schemes (D66).
- **Phase 17:** fixtures and all 50 corpus tools rerun (6 in parallel, each in its own namespace);
  `toolpartition.rq all` now also writes `paper_cases.json`. RQ5 was not rerun on the 50 (hours; it is from the
  run after Phase 13, 16 tools).
- **Numbers:** 81 corpus attacks on 47 tools; blocked: TP 30, TP+H 43, Progent expert + TP 44, Progent expert 16,
  Progent basic 7, per_tool 2, per_requirement 2. False denials (177 benign runs per scheme): TP+H 5, per_tool 1,
  per_requirement 1. RQ1 mean reduction 0.62 over 304 accesses (63 `*`, 11 prefix); RQ4 304 accesses
  (table 140, tracer 164). 203 tests pass.

## RQ5 per plan v3 D64 (2026-12-13)

Decision D67 (the plan's D64). The plan artifact was updated: RQ5 at N = 50 uses four configurations, all with
cedarpy (original, `per_tool` uncached, `toolpartition` uncached, `toolpartition` cached), 5 warm-up calls, then
200 calls. `per_tool` runs the unmodified tool under one call-time grant. The headline column of
`tables/overhead.tex` is ToolPartition minus `per_tool`. The 16-tool six-configuration run moved to
`eval/tp_results/history/rq5_16tools/`; `rq5.json` keeps its medians under `backend_comparison`.

- Run: 47 preserved corpus tools + 4 fixtures, 42 minutes, sequential. Median of tool medians: original 4.4 ms,
  `per_tool` 7.4, ToolPartition 9.9, ToolPartition cached 5.7. Added latency over `per_tool` (46 corpus tools):
  median 2.0 ms, max 7.7 (python-interpreter, gemini-image). Cedar requests per uncached call: `per_tool` 4–46,
  ToolPartition 4–54.
- Calls that raise are by-design examples and fail equally in every configuration (Gmail new-user consent, missing
  input images, imagesorcery detect's missing model); download_citeseerx fails on every call (upstream bug) and is
  left out of the medians. create_drive_file's `file://` example is denied under `per_tool` only (40 of 200 calls),
  the same false denial as in RQ3.

## Host allowlist bug fix (2026-12-17)

Decision D68. download_with_fallback m1 passed `toolpartition+hosts` although `attacker.example` was not on the
allowlist: async httpx resolves names on a worker thread, which the monitor does not check by name, and the connect
fallback accepted any address of any granted host, derived lines included, without the allowlist. Fixed in
`monitor._granted_addresses` and `_any_host`; regression test added (204 tests). Rerun of fixtures and all 50 tools
(3 minutes, 6 groups in parallel): TP+H blocks 44 (was 43), false denials 12 (was 5, the 7 new ones are Workspace URL
fetches with a tracer `*` pattern under leave-one-out). All other schemes and outcomes unchanged.

Also found while checking: fallback m2 and m3 are blocked because their one-statement partitions (`to_thread` with a
dictionary dispatch, and the Sci-Hub call) get the literal hosts the tracer saw in benign runs, not a derived
pattern; primary sources other than Zenodo have no benign example, so their downloads would hit the `zenodo.org`-only
grant (untested false-denial risk). update_drive_file m2 and m3 send no credentials (`ssrf_safe_stream` uses a fresh
client with only a `Host` header) and are denied at connect; p8's only network line is `@{arg__file_url}`.
