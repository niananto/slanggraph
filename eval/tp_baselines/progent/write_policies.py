"""Write POLICIES.md: the Progent policies each tool is evaluated with."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from toolpartition import progent
from toolpartition.fixture_attacks import CASES

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).with_name("POLICIES.md")

HEAD = """# Progent policies (Phase 10)

Decisions come from Progent's released checker, `secagent.check_tool_call`, at
the pinned commit `5be7b63` (`eval/PINS.md`; checkout in `vendor/`). The
adapter (`eval/adapters/progent_style.py`) was audited: it contains no policy
semantics and calls the injected checker. Here the checker is called directly
(`toolpartition/progent.py`).

Policies use Progent's format, `{tool: [(priority, effect, {arg: restriction},
fallback)]}`: one allow rule (`effect 0`), refusal with a message otherwise
(`fallback 0`). A string restriction is a regex applied with `re.match`, which
anchors at the start only; a dict is a JSON schema.

Both strengths are derived from each tool's benign examples, so benign calls
pass by construction:

| Argument values in the examples | `basic` (what a generator writes) | `expert` (hand-written templates) |
| --- | --- | --- |
| URLs | one of the example scheme+host prefixes | `^(origins)(:port)?(/[^@\\s]*)?$`: exact host, no user-info |
| Paths (contain `/`) | the examples' common directory, as a prefix | `^dir/` then no `..` segment, anchored |
| Names (no `/`) | `[\\w.\\- ]+`, a prefix match | `^(?!\\.\\.?$)[\\w.\\- ]+$`, anchored |
| Other | JSON type | JSON type |

`{home}` and `{work}` stand for the sandbox directories; at run time they are
the actual paths. Progent decides at call time only: an allowed call runs
unconfined, unless combined with ToolPartition (`progent_expert+toolpartition`).
"""


def section(name: str, examples: list[dict]) -> str:
    lines = [f"## `{name}`", "", f"Benign examples: {len(examples)}.", ""]
    for strength in ("basic", "expert"):
        policy = progent.policy(name, examples, strength)
        lines += [f"**{strength}**", "", "```json", json.dumps(policy, indent=2), "```", ""]
    return "\n".join(lines)


def main() -> None:
    parts = [HEAD, "# Fixtures", ""]
    for function, benign, _ in CASES:
        parts.append(section(function.__name__, [benign]))
    parts += ["# Corpus", ""]
    for path in sorted((ROOT / "eval/tp_corpus/tools").glob("*.yaml")):
        tool = yaml.safe_load(path.read_text())
        parts.append(
            section(tool["function"], tool["examples"]).replace(
                f"## `{tool['function']}`", f"## `{tool['id']}`", 1
            )
        )
    OUT.write_text("\n".join(parts))
    print(OUT)


if __name__ == "__main__":
    main()
