# slangGraph: ToolPartition branch

This branch, `tool-partition`, holds **ToolPartition**. ToolPartition gives
agent tools least privilege by splitting each tool into privilege partitions,
one per resource access. Cedar authorizes each partition when the tool enters
it, and an audit-hook monitor checks every access against that partition's
grant.

**→ Start with [`toolpartition/README.md`](toolpartition/README.md).** It
covers the results, how the system works, setup, how to rerun the evaluation,
and the known limitations.

## What's in this branch

| Path | Contents |
|---|---|
| [`toolpartition/`](toolpartition/) | The ToolPartition package and its tests. Design notes are in [`NOTES.md`](toolpartition/NOTES.md) and every decision is in [`DECISIONS.md`](toolpartition/DECISIONS.md). |
| [`eval/tp_corpus/`](eval/tp_corpus/) | The 50-tool corpus: tool configs and pinned repositories ([`PINS.md`](eval/tp_corpus/PINS.md)). |
| [`eval/tp_attacks/`](eval/tp_attacks/) | Attacks for each tool. |
| [`eval/tp_baselines/`](eval/tp_baselines/) | Progent baseline policies. |
| [`eval/tp_results/`](eval/tp_results/) | Results: `rq1–5.json`, `paper_cases.json`, the LaTeX tables and the figure. |
| [`eval/tp_report/`](eval/tp_report/) | Builder for the results page. |
| [`eval/tp_rq.sh`](eval/tp_rq.sh) | Reruns the whole evaluation. |
| [`libs/`](libs/) | The slangGraph fork of LangGraph that ToolPartition builds on. Its security framework is in [`libs/prebuilt/langgraph/prebuilt/security/`](libs/prebuilt/langgraph/prebuilt/security/), documented in [`docs/security/`](docs/security/README.md). |

## Quick start

Run the ToolPartition tests. They run in an isolated network namespace and
need Linux with unprivileged user namespaces.

```bash
toolpartition/run_tests.sh
```

Rebuild the RQ files and tables from the committed results:

```bash
eval/tp_rq.sh --tables-only
```

The full setup (venvs, vendored corpus, Cedar) is in
[`toolpartition/README.md`](toolpartition/README.md#setup).

## Base

slangGraph is a security framework for LangGraph tool calls, modelled on
Linux Security Modules (LSM). It is pinned to LangGraph `1.2.12`
(`langgraph-prebuilt` `1.1.0`) and LangChain `1.4.3`.

- [`docs/VERIFIED.md`](docs/VERIFIED.md): source-level integration checks.
- [`docs/BASELINES.md`](docs/BASELINES.md): test and performance baselines.

LangGraph is by LangChain Inc.
([upstream](https://github.com/langchain-ai/langgraph),
[docs](https://docs.langchain.com/oss/python/langgraph/overview)) and is
released under the MIT [license](LICENSE).
