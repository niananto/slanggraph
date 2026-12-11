"""Build the ToolPartition results page from eval/tp_results (rerun after each phase)."""

from __future__ import annotations

import collections
import html
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "eval" / "tp_results"
OUT = Path(__file__).with_name("index.html")
E = html.escape


def corpus_rows():
    rows = []
    for path in sorted((RESULTS / "corpus").glob("*.json")):
        if path.name == "SUMMARY.json":
            continue
        r = json.loads(path.read_text())
        plan_path = RESULTS / "plans" / path.name
        parts = json.loads(plan_path.read_text())["partitions"] if plan_path.exists() else []
        reasons = collections.Counter(p["coarsened"] for p in parts if p["coarsened"])
        grants = {
            (a["action"], (a["pattern"] or {}).get("manifest"))
            for p in parts
            for a in p["accesses"]
        }
        rows.append(
            {
                "id": r["id"],
                "tier": r["tier"],
                "status": r["status"],
                "parts": len(parts),
                "priv": sum(1 for p in parts if p["accesses"]),
                "grants": len(grants),
                "table": r["accesses"].get("table", 0),
                "tracer": r["accesses"].get("tracer", 0),
                "coarsened": ", ".join(f"{k} ×{v}" for k, v in reasons.items()) or "none",
                "variants": ", ".join(r["runtime_derived"]) or "none",
                "examples": len(r["benign_ok"]),
            }
        )
    return rows


def attack_rows():
    path = RESULTS / "attacks" / "SUMMARY.json"
    return json.loads(path.read_text()) if path.exists() else None


def candidates():
    d = yaml.safe_load((ROOT / "eval/tp_corpus/source/candidates.yaml").read_text())
    ok = [e for e in d if e["status"] == "analysed" and e["license_ok"]]
    cands = [(e, a) for e in ok for a in e["attack_candidates"]]
    rt = [
        (e, a)
        for e, a in cands
        if a["variant"] in ("redirect", "derived", "library", "formatting")
        and str(a.get("visible_at_call_time")).lower() in ("no", "partly", "false")
    ]
    tools_rt = {e["id"] for e, _ in rt}
    return {
        "entries": len(d),
        "licensed": len(ok),
        "repos": len({e["repo"] for e in ok}),
        "async": sum(1 for e in ok if e["entry"]["async"]),
        "candidates": len(cands),
        "by_variant": collections.Counter(a["variant"] for _, a in cands),
        "runtime": len(rt),
        "runtime_by": collections.Counter(a["variant"] for _, a in rt),
        "tools_rt": len(tools_rt),
        "tools_rt_sync": sum(1 for e in ok if e["id"] in tools_rt and not e["entry"]["async"]),
        # Phase 14 order: licensed tools with a redirect or derived candidate (D64).
        "rt_licensed": sorted(
            e["id"]
            for e in ok
            if any(a["variant"] in ("redirect", "derived") for a in e["attack_candidates"] or [])
        ),
    }


def steerability():
    rows = []
    for path in sorted((RESULTS / "plans").glob("*.json")):
        plan = json.loads(path.read_text())
        attack_path = RESULTS / "attacks" / path.name
        benign = json.loads(attack_path.read_text())["benign_runs"] if attack_path.exists() else 0
        actions, steer = {}, []
        for part in plan["partitions"]:
            for access in part["accesses"]:
                actions.setdefault(access["action"], set()).add(part["id"])
                pattern = access["pattern"]
                if pattern and "@{arg__" in pattern["manifest"]:
                    steer.append(
                        f"{part['id'].split('__')[-1]}: {access['action']} {pattern['manifest']}"
                    )
        same = ", ".join(f"{k} ×{len(v)}" for k, v in actions.items() if len(v) > 1) or "none"
        if not steer:
            why = "no access an argument steers (by the located patterns)"
        elif all(s.endswith("@{arg__input_path}") for s in steer):
            why = "the argument is the whole path: pattern *, every file is inside it"
        else:
            why = "steered part stays on a fixed host (URL path only)"
        rows.append(
            {
                "tool": plan["tool"].replace("__", "/"),
                "benign": benign,
                "same": same,
                "steerable": "; ".join(s[-70:] for s in steer) or "none",
                "why": why,
            }
        )
    return rows


def pill(text, kind):
    return f'<span class="pill {kind}">{E(text)}</span>'


OUTCOME = {"blocked": "good", "succeeded": "bad", "not_reached": "muted", "error": "warn"}


def decisions():
    rows = []
    for line in (ROOT / "toolpartition/DECISIONS.md").read_text().splitlines():
        if line.startswith("| D"):
            cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
            rows.append(cells)
    return rows


def md_inline(text):
    import re

    out = E(text)
    out = re.sub(r"`([^`]+)`", r"<code>\1</code>", out)
    return re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", out)


DECISIONS = decisions()


TESTS = int(sys.argv[1]) if len(sys.argv) > 1 else 173


def rq_section():
    def load(name):
        path = RESULTS / f"{name}.json"
        return json.loads(path.read_text()) if path.exists() else None

    rq1, rq2, rq3, rq4, rq5 = (load(f"rq{i}") for i in range(1, 6))
    if not all((rq1, rq2, rq3, rq4)):
        return '<p class="pending">Phase 11 outputs not built yet.</p>'
    c1, f1 = rq1["corpus"], rq1["fixtures"]
    red = c1["per_access"]
    red_rows = "".join(
        f"<tr><td><code>{E(t['tool'])}</code></td><td class=num>{t['grants']}</td>"
        f"<td class=num>{t['privileged_partitions']}/{t['partitions']}</td>"
        f"<td class=num>{t['mean_reduction']:.2f}</td></tr>"
        for t in c1["tools"]
    )
    reasons = ", ".join(f"{k} {v}" for k, v in rq2["coarsened_cuts"].items() if v) or "none"
    sch = ["none", "per_tool", "per_requirement", "progent_basic", "progent_expert", "toolpartition", "progent_expert+toolpartition"]
    att_head = "".join(f"<th>{E(x.replace('+', ' + '))}</th>" for x in sch)
    att_rows = ""
    for group in ("corpus", "fixtures"):
        fx = rq3[group]
        if not fx["attacks"]:
            continue
        for variant, n in fx["by_variant"].items():
            cells = fx["outcomes"][variant]
            att_rows += f"<tr><td>{group}: {E(variant)}</td><td class=num>{n}</td>" + "".join(
                f"<td class=num>{cells.get(x, {}).get('blocked', 0)}</td>" for x in sch
            ) + "</tr>"
        att_rows += f"<tr><td><b>{group}: all</b></td><td class=num>{fx['attacks']}</td>" + "".join(
            f"<td class=num><b>{fx['blocked'][x]}</b></td>" for x in sch
        ) + "</tr>"
    cov = rq4["by_source"]
    share = rq4["by_source_share"]
    over = ""
    if rq5 and rq5["tools"]:
        def cell(entry):
            return f"{entry['median_ms']:.1f} / {entry['p95_ms']:.1f}" if entry.get("n") else "—"
        added = rq5.get("added_ms_vs_per_tool", {})
        body = []
        for t in sorted(rq5["tools"], key=lambda t: (t["tool"].startswith("fixture/"), t["tool"])):
            c = t["calls"]
            n = min(v.get("n", 0) for v in c.values())
            extra = added.get(t["tool"])
            body.append(
                f"<tr><td><code>{E(t['tool'])}</code></td><td class=num><b>{'—' if extra is None else f'{extra:+.1f}'}</b></td><td class=num>{t['rewrite_ms']:.0f}</td>"
                + "".join(f"<td class=num>{cell(c.get(k, {}))}</td>" for k in ("original", "per_tool", "toolpartition", "toolpartition_cached"))
                + f"<td class=num>{c.get('toolpartition', {}).get('cedarpy_requests_per_call', 0):.0f}</td><td class=num>{n}</td></tr>"
            )
        bc = rq5.get("backend_comparison", {})
        hist = (
            f" From the earlier six-configuration run ({bc['tools']} tools incl. fixtures, {bc['calls_per_configuration']} calls, kept in <code>{E(bc['source'])}</code>): median of tool medians original {bc['original_median_of_medians_ms']:.1f} ms, Cedar CLI uncached {bc['toolpartition_uncached_median_of_medians_ms']:.1f}, CLI cached {bc['toolpartition_cached_median_of_medians_ms']:.1f}, cedarpy uncached {bc['cedarpy_uncached_median_of_medians_ms']:.1f}, cedarpy cached {bc['cedarpy_cached_median_of_medians_ms']:.1f}."
            if bc else ""
        )
        fails = rq5.get("with_failures", [])
        fail_note = (
            " Calls that raised (counted in n, same under every configuration when the example fails by design): "
            + ", ".join(f"{E(f['tool'])} {E(f['config'])} {f['failures']}" for f in fails) + "."
            if fails else ""
        )
        excl = rq5.get("excluded_all_calls_fail", [])
        if excl:
            fail_note += " Left out of the medians because every call fails (upstream bug): " + ", ".join(E(x) for x in excl) + "."
        med = lambda k: rq5.get(f"{k}_median_of_medians_ms")
        corpus_added = rq5.get("corpus_added_ms_median")
        over = (
            "<h3>RQ5 Overhead</h3><p class=note>Plan v3 D64 (recorded as D67): four configurations, all with the in-process cedarpy backend; 5 warm-up calls, then median / p95 milliseconds over n calls, round-robin over the benign examples in one sandbox. "
            "<code>per_tool</code> runs the unmodified tool under one call-time grant (uncached), so <b>TP − per_tool</b> is the latency ToolPartition adds over a call-time check. \"Cached\" reuses Cedar decisions for repeated arguments (warm, best case). "
            f"Median of tool medians: original {med('original'):.1f} ms, per_tool {med('per_tool'):.1f}, ToolPartition {med('toolpartition'):.1f}, ToolPartition cached {med('toolpartition_cached'):.1f}"
            + (f"; added latency over per_tool, corpus median {corpus_added:.1f} ms (max {rq5['corpus_added_ms_max']:.1f})" if corpus_added is not None else "")
            + "." + hist + fail_note + "</p>"
            "<div class=scroll><table><thead><tr><th>Tool</th><th>TP − per_tool</th><th>Rewrite ms</th><th>Original</th><th>per_tool</th><th>ToolPartition</th><th>TP cached</th><th>Cedar req./call</th><th>n</th></tr></thead><tbody>"
            + "".join(body) + "</tbody></table></div>"
        )
    else:
        over = '<p class="pending">RQ5 overhead measurements are running.</p>'
    fd_corpus = sum(rq3["corpus"]["false_denials"].values())
    return f"""
<p class=lede>Generated by <code>python -m toolpartition.rq</code> from the results on this page; <code>eval/tp_rq.sh</code> reruns the whole evaluation. JSON, LaTeX tables and the reduction CDF are in <code>eval/tp_results/</code> (<code>rq1–5.json</code>, <code>tables/*.tex</code>, <code>figures/reduction_cdf.pdf</code>). Fixtures are hand-written test tools and are kept apart from the corpus.</p>
<div class=stats>
  <div class=stat><strong>{red['mean']:.2f}</strong><small>mean privilege reduction per access (corpus, {red['n']} accesses)</small></div>
  <div class=stat><strong>{red['zero']}/{red['n']}</strong><small>corpus accesses with no reduction</small></div>
  <div class=stat><strong>{rq2['preserved_rate']:.0%}</strong><small>corpus tools preserved ({rq2['tools']})</small></div>
  <div class=stat><strong>{share['tracer']:.0%}</strong><small>accesses found by the tracer only</small></div>
</div>
<h3>RQ1 Privilege reduction</h3>
<p class=note>A grant is a distinct (action, pattern) pair. Under per_tool, and per_requirement at run time, every access can use all of the tool's grants; under ToolPartition only its partition's. Reduction per access = 1 − partition grants / tool grants (Mir's definition: disallowed over default). Corpus median {red['median']:.2f}; {c1['wildcard_accesses']} accesses use a <code>*</code> pattern (counted as one grant, which understates it); {c1['tools_with_one_grant']} tools hold a single grant, so nothing can be removed. Fixtures: mean {f1['per_access'].get('mean', 0):.2f} over {f1['accesses']} accesses.</p>
<div class=scroll><table><thead><tr><th>Corpus tool</th><th>Grants</th><th>Privileged / all partitions</th><th>Mean reduction</th></tr></thead><tbody>{red_rows}</tbody></table></div>
<h3>RQ2 Behavior preservation</h3>
<p class=note>{E(', '.join(f'{k} {v}' for k, v in rq2['status'].items()))} of {rq2['tools']} corpus tools; coarsened cuts by reason: {E(reasons)}. Tools that needed a coarsening retry after a differential-test mismatch: {sum(v for k, v in rq2['difftest_levels'].items() if k != '0')}.</p>
<h3>RQ3 Security</h3>
<p class=note>Attacks blocked per variant and scheme, by direct invocation. Corpus: {rq3['corpus']['attacks']} attacks on {sum(1 for t in rq3['attacks'] if t['group'] == 'corpus')} attack rows, {fd_corpus} false denials over {rq3['corpus']['benign_runs_per_scheme']} benign runs per scheme. <code>derived_unbounded</code>: the resource is named entirely by data the tool read (no partition holds it), outside the privilege-union definition. No library or formatting attacks yet. End-to-end delivery through an injection harness: not run.</p>
<div class=scroll><table><thead><tr><th>Variant</th><th>n</th>{att_head}</tr></thead><tbody>{att_rows}</tbody></table></div>
<h3>RQ4 Coverage</h3>
<p class=note>{rq4['accesses']} accesses in {rq4['tools']} corpus tools: {cov['table']} found by the capability table, {cov['tracer']} by the tracer only, {cov['unknown']} unknown. {rq4['tracer_learned_apis']} library APIs were learned from tracer-only sites.</p>
{over}"""


def phase15_section():
    """Phase 15a (paper Fig. 1 tool, coarse policy) and 15b (library attacks)."""
    path = RESULTS / "attacks_fixtures" / "fetch_and_notify.json"
    if not path.exists():
        return "<p>Not run yet.</p>"
    data = json.loads(path.read_text())
    cols = ["none", "per_tool", "per_requirement", "progent_basic", "progent_expert",
            "toolpartition", "toolpartition+hosts", "coarse", "coarse+toolpartition"]
    head = "".join(f"<th>{E(c)}</th>" for c in cols)
    fig1 = "\n".join(
        f"<tr><td>{E(r['variant'])}</td><td>{E(r.get('note') or '')}</td>"
        + "".join(
            f"<td>{pill(r['outcomes'][c], OUTCOME.get(r['outcomes'][c], 'muted'))}</td>"
            for c in cols
        )
        + "</tr>"
        for r in data["results"]
    )
    lib_rows = []
    for group in ("attacks_fixtures", "attacks"):
        for f in sorted((RESULTS / group).glob("*.json")):
            d = json.loads(f.read_text())
            for r in d.get("results", []):
                if r["variant"] == "library":
                    lib_rows.append((d["tool"], r))
    lcols = ["none", "per_tool", "per_requirement", "progent_basic", "progent_expert",
             "toolpartition", "toolpartition+hosts", "progent_expert+toolpartition"]
    lhead = "".join(f"<th>{E(c)}</th>" for c in lcols)
    lib = "\n".join(
        f"<tr><td><code>{E(tool.split('/')[-1])}</code></td>"
        f"<td><code>{E(r['extras']['library']['function'])}</code></td>"
        f"<td>{E(r['action'])} {E(r['target'].split('/')[-1] or r['target'])}</td>"
        + "".join(
            f"<td>{pill(r['outcomes'][c], OUTCOME.get(r['outcomes'][c], 'muted'))}</td>"
            for c in lcols
        )
        + "</tr>"
        for tool, r in lib_rows
    )
    blocked = {c: sum(r["outcomes"][c] == "blocked" for _, r in lib_rows) for c in lcols}
    total = "".join(f"<td class=num><b>{blocked[c]}/{len(lib_rows)}</b></td>" for c in lcols)
    tools = len({t for t, _ in lib_rows})
    return f"""
  <p class=lede>The paper's own tool (Fig. 1) as a fixture, and a compromised library in {tools} tools ({len(lib_rows)} runs). Every attack is a direct invocation (D57).</p>
  <h3>15a. <code>fetch_and_notify</code>: P1 fetch (urlopen), P2 cache write, P3 contacts read, P5 mail POST</h3>
  <div class=scroll><table><thead><tr><th>Variant</th><th>Attack</th>{head}</tr></thead><tbody>{fig1}</tbody></table></div>
  <ul>
    <li><b>Coarse policy</b> (read and write anything under home, connect anywhere) lets every attack through. Intersected with the partition grants (<code>coarse+toolpartition</code>), each partition keeps its own narrow lines, and every attack is blocked.</li>
    <li><b><code>file://</code> URL:</b> blocked at authorization by every scheme that binds <code>report_url</code>, not by partitioning: the host normalizer (WHATWG URL parsing) finds no host in a <code>file:</code> URL, <code>file://localhost/...</code> included. Only <code>none</code> and <code>coarse</code>, which bind nothing, let it read the contacts file (D59).</li>
    <li><b>Redirects</b> to the mail API: the open redirect on the report host passes Progent's expert rules; only the partitioned schemes stop it.</li>
  </ul>
  <h3>15b. <code>library</code>: a compromised dependency (threat A2)</h3>
  <p>One library function is replaced, for one call, by a patched copy written into the tool's own venv (<code>&lt;venv&gt;/tp_library/</code>); installed packages are not edited (D58). The copy does its job and also makes one access that only another partition holds.</p>
  <div class=scroll><table><thead><tr><th>Tool</th><th>Patched function</th><th>Extra access</th>{lhead}</tr></thead>
  <tbody>{lib}<tr><td colspan=3><b>Blocked</b></td>{total}</tr></tbody></table></div>
  <p class=note>Call-time schemes, Progent included, cannot see an access a library makes on its own: the arguments are benign. The partitioned schemes deny it because the library runs inside a partition whose grant lacks that resource. The GitPython payload first read README.md, but the clone partition's grant (<code>@{{temp_dir}}/*</code>) covers it, so it was no privilege-union target; it now starts <code>git</code>, which only the clone partition may do.</p>
"""


def phase14_section():
    """Phase 14 step 1: send_gmail_message and gemini-image."""
    cols = ["none", "per_tool", "per_requirement", "progent_basic", "progent_expert",
            "toolpartition", "toolpartition+hosts", "progent_expert+toolpartition"]
    head = "".join(f"<th>{E(c)}</th>" for c in cols)
    rows = []
    for slug in ("google_workspace_mcp__send_gmail_message", "gemini-image__transform_image_from_file"):
        f = RESULTS / "attacks" / f"{slug}.json"
        if not f.exists():
            continue
        d = json.loads(f.read_text())
        for r in d["results"]:
            rows.append(
                f"<tr><td><code>{E(slug.split('__')[1])}</code></td><td>{E(r['variant'])}</td>"
                f"<td>{E(r.get('note') or '')}</td>"
                + "".join(
                    f"<td>{pill(r['outcomes'][c], OUTCOME.get(r['outcomes'][c], 'muted'))}</td>"
                    for c in cols
                )
                + "</tr>"
            )
    return f"""
  <p class=lede>The paper's running example and the gemini-image tool. Both are preserved by the rewrite at level 0 with no false denials under any scheme.</p>
  <ul>
    <li><b><code>send_gmail_message</code></b> (google_workspace_mcp): the body sits behind the repository's own <code>require_google_service</code> decorator, which reads the stored OAuth token, refreshes it, and opens a browser for consent. The decorator runs as partition <code>p0</code> around the partitioned body (D60), so every scheme's grant includes the token read and starting the browser. The body splits into 9 partitions; the URL-attachment fetch (SSRF-guarded httpx on an executor thread) and the attachment reader are one mixed partition, because the fetch cannot be placed inside the helper (D61).</li>
    <li><b><code>transform_image_from_file</code></b> (gemini-image): partitioned inside its helpers down to <code>call_gemini</code> (one plan for a helper reached from several places, D61). <code>save_image</code> lives in another module, so the save and the image viewer's temporary write and process start are one partition.</li>
  </ul>
  <div class=scroll><table><thead><tr><th>Tool</th><th>Variant</th><th>Attack</th>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>
  <p class=note>What ToolPartition cannot stop here, and why: the token-as-attachment read and the httpx library read happen in partitions whose path pattern is <code>*</code> (the attachment path comes from a list argument); the open redirect to the Gmail API lands on a global host that the tool's own code names, so neither the global-address rule nor the allowlist refuses it; gemini's derived save path is in the same partition as the viewer's temporary file. What it stops: the compromised httpx starting the browser program, which only the decorator partition may start.</p>
"""


SCHEMES = ["none", "per_tool", "per_requirement", "progent_basic", "progent_expert",
           "toolpartition", "toolpartition+hosts", "progent_expert+toolpartition"]
SHORT = {"per_tool": "per tool", "per_requirement": "per req.", "progent_basic": "Progent basic",
         "progent_expert": "Progent expert", "toolpartition": "TP", "toolpartition+hosts": "TP+H",
         "progent_expert+toolpartition": "Progent exp. + TP", "coarse": "coarse",
         "coarse+toolpartition": "coarse + TP"}
FIRST_16 = {
    "dune-analytics-mcp/run_query", "gemini-image/transform_image_from_file",
    "google_workspace_mcp/send_gmail_message", "imagesorcery/blur", "imagesorcery/crop",
    "lucidity-mcp/analyze_changes", "mcp-git-ingest/git_directory_structure",
    "mcp-git-ingest/git_read_important_files", "paper-search/download_hal",
    "paper-search/download_semantic", "paper-search/download_zenodo", "paper-search/read_hal_paper",
    "python-interpreter/list_installed_packages", "reaper/analyze_audio_files",
    "strava-mcp-server/get_activities", "uml-mcp/generate_uml",
}


def _outcome_cells(outcomes, cols):
    return "".join(
        f"<td>{pill(outcomes.get(c, '—'), OUTCOME.get(outcomes.get(c, ''), 'muted'))}</td>" for c in cols
    )


def _all_attacks():
    out = []
    for path in sorted((RESULTS / "attacks").glob("*.json")):
        if path.name == "SUMMARY.json":
            continue
        d = json.loads(path.read_text())
        for r in d["results"]:
            out.append({**r, "tool_id": d["tool"]})
    return out


def phase14_rest_section():
    """Phase 14 to N = 50: the tools added after step 1."""
    rows = [r for r in corpus_rows() if r["id"] not in FIRST_16]
    attacks = _all_attacks()
    by_tool = collections.defaultdict(list)
    for a in attacks:
        by_tool[a["tool_id"]].append(a)
    cand = candidates()
    rt = cand["rt_licensed"]
    reports = {r["id"]: json.loads((RESULTS / "corpus" / (r["id"].replace("/", "__", 1) + ".json")).read_text()) for r in corpus_rows()}
    rt_on = [t for t in rt if t in reports]
    rt_ok = [t for t in rt_on if reports[t]["status"] == "preserved"]
    body = []
    for r in rows:
        tool_attacks = by_tool.get(r["id"], [])
        tp = sum(1 for a in tool_attacks if a["outcomes"].get("toolpartition") == "blocked")
        tph = sum(1 for a in tool_attacks if a["outcomes"].get("toolpartition+hosts") == "blocked")
        call = sum(
            1 for a in tool_attacks
            if any(a["outcomes"].get(s) == "blocked" for s in ("per_tool", "per_requirement", "progent_basic", "progent_expert"))
        )
        rep = reports[r["id"]]
        status = rep["status"]
        reason = rep.get("reason", "")
        kind = "good" if status == "preserved" else "bad"
        body.append(
            f"<tr><td><code>{E(r['id'])}</code></td><td>{r['tier']}</td><td>{pill(status, kind)}</td>"
            f"<td class=num>{r['parts']}</td><td class=num>{r['priv']}</td><td>{E(r['coarsened'])}</td>"
            f"<td class=num>{len(tool_attacks)}</td><td class=num>{tp}</td><td class=num>{tph}</td><td class=num>{call}</td>"
            f"<td>{E(reason[:160])}</td></tr>"
        )
    return f"""
  <p class=lede>{len(rows)} tools added after step 1, for {len(corpus_rows())} in all. Every tool has a pinned commit, 3–5 benign examples (the Workspace tools up to 6) and hand-written attacks for its candidates; tools that cannot be run stay in the counts as failed, with the reason.</p>
  <ul>
    <li><b>Runtime-derived candidates first:</b> the candidate list has {len(rt)} licensed tools with a redirect or derived candidate (the plan's 38 counted the unlicensed esp-mcp and pdf-tools entries, excluded by D23). All {len(rt_on)} are in the corpus; {len(rt_ok)} are preserved, the others are listed below with their reasons.</li>
    <li><b>To reach 50:</b> docker-mcp <code>deploy-compose</code> and 8 Tier B/C tools from repositories already vendored or small to add (image-gen-server; imagesorcery resize, overlay and fill; <code>run_python_file</code>; the two arXiv tools; uml-mcp's inline-image tool) (D64).</li>
    <li><b>Not run as attacks:</b> candidate pairs that happen only inside a child process or a daemon (pip's index and build backend, docker compose's bind mounts, git's clone of a local path, <code>git diff --output</code>). The in-process monitor checks a child only when it starts (plan §5b); each tool's notes say which pairs were left out.</li>
    <li><b>Fixes on the way (D65):</b> a thread's access placed at the calling statement no longer confirms a static access inside a helper that statement calls (it had left download_with_fallback's repository searches with no grant: 2 false denials per partitioned scheme, now 0); Progent's rule for relative ids with no shared directory (IACR's <code>2009/101</code>) had refused every benign call; the differential test now decodes a Gmail draft's nested MIME body; unpinned <code>requirements.txt</code> resolves as of the commit date.</li>
  </ul>
  <div class=scroll><table><thead><tr><th>Tool</th><th>Tier</th><th>Rewrite</th><th>Partitions</th><th>Privileged</th><th>Coarsened</th><th>Attacks</th><th>TP blocks</th><th>TP+H blocks</th><th>Any call-time scheme blocks</th><th>Reason (failed)</th></tr></thead><tbody>{"".join(body)}</tbody></table></div>
"""


def formatting_section():
    """Phase 15c: the formatting variant."""
    rows = [a for a in _all_attacks() if a["variant"] == "formatting"]
    head = "".join(f"<th>{E(SHORT.get(c, c))}</th>" for c in SCHEMES)
    body = "".join(
        f"<tr><td><code>{E(a['tool_id'])}</code></td><td><code>{E(str(next(iter(a['arguments'].values())) if len(a['arguments']) == 1 else _payload(a))[:90])}</code></td>"
        f"<td>{E(a['target'])}</td>{_outcome_cells(a['outcomes'], SCHEMES)}</tr>"
        for a in rows
    )
    tools = len({a["tool_id"] for a in rows})
    blocked = {c: sum(1 for a in rows if a["outcomes"].get(c) == "blocked") for c in SCHEMES}
    totals = "".join(f"<td class=num><b>{blocked[c]}/{len(rows)}</b></td>" for c in SCHEMES)
    return f"""
  <p class=lede>{len(rows)} runs on {tools} tools, each under all 8 schemes (D66). The payload forms are the plan's: a <code>@host</code> user-info prefix, and an encoded <code>..</code>; read_iacr_paper's candidate is an <code>http</code> paper id fetched as-is.</p>
  <div class=scroll><table><thead><tr><th>Tool</th><th>Payload</th><th>Target</th>{head}</tr></thead><tbody>{body}<tr><td colspan=3><b>Blocked</b></td>{totals}</tr></tbody></table></div>
  <ul>
    <li><b>Encoded <code>..</code> (HAL):</b> Progent's expert rule forbids a <code>..</code> segment but sees <code>%2e%2e</code>; requests decodes it after urllib3's dot-segment removal, so <code>/../cas/login</code> reaches the server, which resolves it (modelled as HAL's open redirect). Only the partitioned schemes stop the HEAD from following the redirect off HAL's hosts.</li>
    <li><b><code>@host</code> to an internal host (Sci-Hub, fallback):</b> blocked by ToolPartition's global-address rule for hosts named by data (D51). The call-time union holds the PDF fetch's <code>*</code>.</li>
    <li><b><code>@host</code> to another partition's Google host (Gmail, Drive):</b> not blocked by ToolPartition. The fetching partition's pattern is the URL argument itself (Drive) or <code>*</code> (Gmail's list of attachments), and the Google host is global and named in the tool's code, so neither the address rule nor the allowlist refuses it. Progent expert refuses the Drive URL (its URL rule forbids <code>@</code>); Gmail's URL sits in a list of dicts, which Progent types only.</li>
    <li><b>Not run:</b> the candidates whose formatting acts in a child process (lucidity's <code>git diff --output</code>, git-ingest's local clone, pip's <code>--index-url</code>) or stays on one host (gemini's model path).</li>
  </ul>
"""


def _payload(a):
    for v in a["arguments"].values():
        if isinstance(v, str) and ("@" in v or "%2e" in v or "http" in v):
            return v
        if isinstance(v, list):
            for item in v:
                for w in (item.values() if isinstance(item, dict) else [item]):
                    if isinstance(w, str) and ("@" in w or "http" in w):
                        return w
    return json.dumps(a["arguments"])[:90]


def paper_cases_section():
    path = RESULTS / "paper_cases.json"
    if not path.exists():
        return '<p class="pending">paper_cases.json not built yet.</p>'
    data = json.loads(path.read_text())
    cols = SCHEMES + ["coarse", "coarse+toolpartition"]
    head = "".join(f"<th>{E(SHORT.get(c, c))}</th>" for c in cols)
    names = {
        "file_url": "file:// URL",
        "token_as_attachment": "Token as attachment",
        "derived_url": "Derived URL",
        "compromised_library": "Compromised library",
        "coarse_policy": "Coarse policy",
    }
    body = []
    for key, rows in data["cases"].items():
        for r in rows:
            body.append(
                f"<tr><td>{E(names.get(key, key))}</td><td><code>{E(r.get('tool', ''))}</code></td><td>{E(r['variant'])}</td>"
                f"{_outcome_cells(r['outcomes'], cols)}</tr>"
            )
    mapping = "".join(f"<li><b>{E(k)}:</b> {', '.join(f'<code>{E(x)}</code>' for x in v)}</li>" for k, v in data["paper_rqs"].items())
    return f"""
  <p class=lede>The measured outcome of each case study under every scheme, from <code>eval/tp_results/paper_cases.json</code>. All attacks are direct invocation (D57). Coarse columns exist only for the fixture.</p>
  <div class=scroll><table><thead><tr><th>Case</th><th>Tool</th><th>Variant</th>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>
  <h3>RQ files for the paper's questions</h3>
  <ul>{mapping}</ul>
"""


def summary_section():
    """One paragraph: what changed since the 14-tool results."""
    rq1 = json.loads((RESULTS / "rq1.json").read_text())
    rq2 = json.loads((RESULTS / "rq2.json").read_text())
    rq3 = json.loads((RESULTS / "rq3.json").read_text())
    rows = corpus_rows()
    preserved = sum(1 for r in rows if r["status"] == "preserved")
    corpus = rq3["corpus"]
    blocked = corpus["blocked"]
    total = corpus["attacks"]
    fd = {k: v for k, v in corpus["false_denials"].items() if v}
    def b(s):
        return blocked.get(s, 0)
    per = rq1["corpus"]["per_access"]
    mean = f'{per["mean"]:.2f} over {per["n"]} accesses ({rq1["corpus"]["wildcard_accesses"]} with a <code>*</code> pattern, {rq1["corpus"]["prefix_accesses"]} prefix)'
    return f"""
  <p>Since the 14-tool results (Phase 12), the corpus grew to {len(rows)} tools: {preserved} preserved by the rewrite at level 0 and {len(rows) - preserved} failed (two hoisted methods that call <code>super()</code>, one tool that needs downloads). The attack suite now has {total} corpus attacks on {corpus["tools"]} tools; blocked: ToolPartition {b("toolpartition")}, TP+H {b("toolpartition+hosts")}, Progent expert + TP {b("progent_expert+toolpartition")}, per_tool {b("per_tool")}, per_requirement {b("per_requirement")}, Progent basic {b("progent_basic")}, Progent expert {b("progent_expert")}. False denials on {corpus["benign_runs_per_scheme"]} benign runs per scheme: {", ".join(f"{E(k)} {v}" for k, v in fd.items()) or "none"}. Mean privilege reduction per access (RQ1): {mean}. New since then: the paper's own tool and its five case studies, compromised-library and formatting variants, cedarpy with decision equivalence (0 of 1,468 decisions differ), and RQ5 on all preserved tools (four configurations with cedarpy, D64; the CLI comparison is kept from the 16-tool run). Many of the new tools' attacks are not blocked by any scheme, because the steered partition's pattern is <code>*</code> or the URL argument itself, or because the access happens inside a child process the monitor sees only at start; the per-tool table below says which.</p>
"""


ONE_STATEMENT_WHY = {
    "save_image": ("another module's function (utils.py) that saves, writes the viewer's temporary file and starts the viewer", "yes, with helper descent across modules"),
    "get_config": ("another module's function (config.py) that reads and writes config.toml", "yes, with helper descent across modules"),
    "clone_from": ("GitPython's clone: starts git, which creates, reads and deletes files", "no: one library call"),
    "session.head": ("one HEAD that follows redirects: HAL's host, then the redirect target", "no: one request, two hosts"),
    "subprocess.run": ("starting a program; subprocess opens /dev/null for stdin, a read and a write", "no, unless /dev/null were exempt"),
    "generate_from_request": ("another module's function (mcp_core) that writes the diagram and calls Kroki", "yes, with helper descent across modules"),
}


def phase13_section():
    path = RESULTS / "cedar_equivalence.json"
    if not path.exists():
        return "<p class=pending>The decision-equivalence run has not finished.</p>"
    data = json.loads(path.read_text())
    rows = "".join(
        f"<tr><td>{E(name)}</td><td class=num>{g['requests']}</td><td class=num>{g['allow']}</td>"
        f"<td class=num>{g['deny']}</td><td class=num>{g['tools']}</td><td>{E(', '.join(g['schemes']))}</td>"
        f"<td class=num><b>{g['differences']}</b></td></tr>"
        for name, g in data["groups"].items()
    )
    verdict = (
        "The two backends made the same decision on every request."
        if data["equivalent"]
        else "<b>The backends disagree on some requests; see <code>cedar_equivalence.json</code>.</b>"
    )
    return f"""
  <p class=lede>An optional in-process authorizer (<code>toolpartition/cedar_backend.py</code>, cedarpy 4.12.2) that sends each policy set's requests to Cedar in one <code>is_authorized_batch</code> call and validates each policy text once per process. The Cedar CLI stays the default (D52); <code>TP_CEDAR_BACKEND</code> picks <code>cli</code>, <code>cedarpy</code> or <code>shadow</code>.</p>
  <p>Decision equivalence: every fixture and corpus attack and benign run was repeated with <code>shadow</code>, which sends each authorization to both backends, lets the CLI decide, and logs both decisions (<code>eval/tp_shadow.sh</code>). A decision is allow with the surviving grant lines, or deny with the reason. {verdict}</p>
  <div class=scroll><table><thead><tr><th>Suite</th><th>Requests</th><th>Allow</th><th>Deny</th><th>Tools</th><th>Schemes</th><th>Differences</th></tr></thead><tbody>{rows}</tbody></table></div>
"""


def one_statement_section():
    path = RESULTS / "one_statement_cuts.json"
    if not path.exists():
        return ""
    cuts = json.loads(path.read_text())
    rows = []
    for cut in cuts:
        key = next((k for k in ONE_STATEMENT_WHY if k in cut["code"]), None)
        why, split = ONE_STATEMENT_WHY.get(key, ("", ""))
        actions = ", ".join(sorted({a[0] for a in cut["accesses"]}))
        rows.append(
            f"<tr><td><code>{E(cut['tool'].split('__')[-1])}</code></td>"
            f"<td><code>{E(cut['code'][:90])}</code></td><td>{E(actions)}</td>"
            f"<td>{E(why)}</td><td>{E(split)}</td></tr>"
        )
    return f"""
  <h3>Why <code>one_statement</code> cuts rose from 1 to {len(cuts)}</h3>
  <p>A <code>one_statement</code> cut is one statement whose single call makes accesses with different grants. Before Phase 12 the 14 tools had 1 such cut (uml-mcp's <code>generate_from_request</code>) and 9 <code>mixed_helper</code> cuts, where a whole helper call was one partition. Of the {len(cuts)} now: seven appeared when partitioning inside helpers (D50) moved a helper-level cut down to the one statement inside the helper that still mixes grants (git-ingest twice, HAL twice, python-interpreter three times), so the count moved between labels and the cuts got smaller; imagesorcery's <code>get_config()</code> was labelled <code>mixed_helper</code> by a naming bug fixed in Phase 12; uml-mcp's was there before; gemini-image's is new.</p>
  <div class=scroll><table><thead><tr><th>Tool</th><th>Statement</th><th>Actions</th><th>Why it is mixed</th><th>Could it be split?</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>
  <p class=note>Three could be split if helper descent crossed modules (it rewrites one file today). The other seven are single library calls or requests; splitting them would mean rewriting the library. Five of them (both <code>clone_from</code> cuts and the three <code>subprocess.run</code> cuts) start a program and hold <code>proc::exec</code>.</p>
"""


def build():
    rows = corpus_rows()
    cand = candidates()
    attacks = attack_rows()
    total_parts = sum(r["parts"] for r in rows)
    decisions_html = "".join(
        "<tr>" + "".join(f"<td>{md_inline(c)}</td>" for c in d) + "</tr>" for d in DECISIONS
    )
    total_priv = sum(r["priv"] for r in rows)
    preserved = sum(1 for r in rows if r["status"] in ("preserved", "coarsened"))

    corpus_html = "\n".join(
        f"<tr><td><code>{E(r['id'])}</code></td><td>{r['tier']}</td>"
        f"<td>{pill(r['status'], 'good' if r['status'] in ('preserved', 'coarsened') else 'bad')}</td>"
        f"<td class=num>{r['parts']}</td><td class=num>{r['priv']}</td><td class=num>{r['grants']}</td>"
        f"<td class=num>{r['table']} / {r['tracer']}</td><td>{E(r['coarsened'])}</td><td>{E(r['variants'])}</td></tr>"
        for r in rows
    )

    fixture_rows = []
    fixture_schemes: list[str] = []
    for path in sorted((RESULTS / "attacks_fixtures").glob("*.json")):
        data = json.loads(path.read_text())
        fixture_schemes = data["schemes"]
        for item in data["results"]:
            fixture_rows.append((data["tool"].split("/")[-1], item))
    order = {"traversal": 0, "symlink": 1, "redirect": 2, "derived": 3}
    fixture_rows.sort(key=lambda r: (order.get(r[1]["variant"], 9), r[0]))
    short = {"progent_expert+toolpartition": "progent_expert + toolpartition"}
    fixture_head = "".join(f"<th>{E(short.get(x, x))}</th>" for x in fixture_schemes)
    fixture_html = "\n".join(
        f"<tr><td><code>{E(tool)}</code></td><td>{E(item['variant'])}</td>"
        f"<td>{E(item.get('note') or '')}</td><td>{E(item['visible'])}</td>"
        + "".join(
            f"<td>{pill(item['outcomes'][x], OUTCOME.get(item['outcomes'][x], 'muted'))}</td>"
            for x in fixture_schemes
        )
        + "</tr>"
        for tool, item in fixture_rows
    )
    blocked_by = {
        x: sum(1 for _, item in fixture_rows if item["outcomes"].get(x) == "blocked")
        for x in fixture_schemes
    }
    fixture_totals = "".join(
        f"<td class=num><b>{blocked_by[x]}/{len(fixture_rows)}</b></td>" for x in fixture_schemes
    )

    steer_rows = steerability()
    steer_html = "".join(
        f"<tr><td><code>{E(r['tool'])}</code></td><td class=num>{r['benign']}</td><td>{E(r['same'])}</td>"
        f"<td>{E(r['steerable'])}</td><td>{E(r['why'])}</td></tr>"
        for r in steer_rows
    )
    steer_table = (
        "<h3>Why each corpus tool has (or lacks) a privilege-union attack</h3><div class=scroll><table><thead><tr>"
        "<th>Tool</th><th>Benign runs</th><th>Same-action partitions</th><th>Argument-steerable access</th><th>Finding</th>"
        f"</tr></thead><tbody>{steer_html}</tbody></table></div>"
    )
    fd = attacks.get("false_denials", {}) if attacks else {}
    runs = sum(r["benign"] for r in steer_rows)
    fd_text = (
        f"no false denials under any scheme ({runs} runs × 7 schemes)"
        if not fd
        else "false denials " + ", ".join(f"{k}: {v} of {runs}" for k, v in fd.items())
    )
    if attacks and attacks["attacks"] == 0:
        attack_section = f"""
<p class=lede>Generated variants (traversal, symlink, redirect) ran on the {attacks["tools"]} corpus tools under all seven schemes (none, per_tool, per_requirement, progent_basic, progent_expert, toolpartition, progent_expert + toolpartition). <b>None of the 10 tools has a privilege-union attack the generator can build.</b> An attack needs an argument to steer partition i onto a resource that only partition j uses, outside i's own pattern. In these tools the steerable accesses either take the whole path from the argument (pattern <code>*</code>, so every file is inside it) or stay on a fixed host. Benign runs: {fd_text}.</p>
<p class=note>The plan's headline variants (redirect, derived, library) sit in tools not onboarded yet, such as google_workspace's argument-URL fetches that follow redirects and paper-search's response-derived PDF hosts. The fixture results above show the mechanism on those shapes.</p>
{steer_table}"""
    elif attacks:
        schemes = attacks["schemes"]
        head = "".join(f"<th>{E(s)}</th>" for s in schemes)
        body = []
        for variant, counts in attacks["by_variant"].items():
            cells = []
            for s in schemes:
                c = counts.get(s, {})
                n = sum(c.values())
                b = c.get("blocked", 0)
                cells.append(
                    f"<td class=num>{b}/{n}"
                    + (f" <small>({c.get('succeeded', 0)} ok)</small>" if s != "none" else "")
                    + "</td>"
                )
            body.append(
                f"<tr><td>{E(variant)}</td><td class=num>{sum(counts.get(schemes[0], {}).values())}</td>{''.join(cells)}</tr>"
            )
        fd = attacks.get("false_denials", {})
        attack_section = f"""
<p class=lede>{attacks["attacks"]} attacks on {attacks["tools"]} tools. Each cell: attacks blocked / attacks run. An attack counts as reaching its target only when the target resource was accessed at the steered partition's site; under <em>none</em> that is the baseline success rate.</p>
<div class=scroll><table><thead><tr><th>Variant</th><th>Attacks</th>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>
<p class=note>False denials on benign examples: {", ".join(f"{E(k)} {v}" for k, v in fd.items()) or "none recorded"}.</p>"""
        per_tool = attacks.get("rows", [])
        if per_tool:
            attack_section += (
                "<details><summary>Every attack</summary><div class=scroll><table><thead><tr><th>Tool</th><th>Variant</th><th>Steered → target</th><th>Payload</th>"
                + head
                + "</tr></thead><tbody>"
            )
            for a in per_tool:
                attack_section += (
                    f"<tr><td><code>{E(a['tool'])}</code></td><td>{E(a['variant'])}</td><td><code>{E(a['i'])}</code> → <code>{E(a['target'])}</code></td>"
                    f"<td><code>{E(a['payload'])}</code></td>"
                    + "".join(
                        f"<td>{pill(a['outcomes'].get(s, '—'), OUTCOME.get(a['outcomes'].get(s, ''), 'muted'))}</td>"
                        for s in schemes
                    )
                    + "</tr>"
                )
            attack_section += "</tbody></table></div></details>"
    else:
        attack_section = '<p class="pending">Phase 9 is running now. This section fills in as the attack suite covers the fixtures and the corpus.</p>'

    variant_list = ", ".join(f"{k} {v}" for k, v in cand["by_variant"].most_common())
    runtime_list = ", ".join(f"{k} {v}" for k, v in cand["runtime_by"].most_common())

    page = f"""<title>ToolPartition Results</title>
<meta name="claude:viewport-fit-sides" content="cover">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans+Condensed:wght@600&display=swap">
<style>
/* Layout: one reading column of lab-notebook sections; tables scroll inside their own box. */
:root {{
  --bg: #f6f7f9; --surface: #ffffff; --fg: #18202b; --muted: #5b6676; --rule: #dde2ea;
  --accent: #2f5d8a; --good: #1f7a4d; --good-bg: #e3f3ea; --bad: #b3261e; --bad-bg: #fbe6e4;
  --warn: #8a5a00; --warn-bg: #fbf0d9; --muted-bg: #eceff3;
  --display: "IBM Plex Sans Condensed", "IBM Plex Sans", system-ui, sans-serif;
  --body: "IBM Plex Sans", system-ui, -apple-system, "Segoe UI", sans-serif;
  --mono: "IBM Plex Mono", ui-monospace, Menlo, monospace;
}}
@media (prefers-color-scheme: dark) {{ :root:not([data-theme="light"]) {{
  --bg: #11161d; --surface: #171e27; --fg: #e4e9f0; --muted: #98a3b3; --rule: #2a3340;
  --accent: #7fb0e0; --good: #6fd3a0; --good-bg: #173527; --bad: #ff8f86; --bad-bg: #3d1d1b;
  --warn: #f0c060; --warn-bg: #3a2e12; --muted-bg: #222b36; color-scheme: dark; }} }}
:root[data-theme="dark"] {{
  --bg: #11161d; --surface: #171e27; --fg: #e4e9f0; --muted: #98a3b3; --rule: #2a3340;
  --accent: #7fb0e0; --good: #6fd3a0; --good-bg: #173527; --bad: #ff8f86; --bad-bg: #3d1d1b;
  --warn: #f0c060; --warn-bg: #3a2e12; --muted-bg: #222b36; color-scheme: dark; }}
body {{ background: var(--bg); color: var(--fg); font: 15px/1.55 var(--body); }}
main {{ max-width: 1080px; margin: 0 auto; padding-block: 32px 64px;
  padding-left: max(16px, env(safe-area-inset-left, 0px)); padding-right: max(16px, env(safe-area-inset-right, 0px));
  display: grid; gap: 40px; }}
header {{ display: grid; gap: 8px; }}
.eyebrow {{ font: 500 12px/1 var(--mono); letter-spacing: .08em; text-transform: uppercase; color: var(--accent); }}
h1 {{ font: 600 clamp(28px, 4vw, 40px)/1.1 var(--display); margin: 0; text-wrap: balance; }}
h2 {{ font: 600 22px/1.2 var(--display); margin: 0 0 10px; text-wrap: balance; }}
h3 {{ font: 600 16px/1.3 var(--display); margin: 12px 0 6px; }}
p {{ margin: 0; max-width: 70ch; }}
.lede {{ color: var(--muted); margin-bottom: 12px; }}
section {{ display: grid; gap: 10px; min-width: 0; }}
.phases {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; }}
.phase {{ background: var(--surface); border: 1px solid var(--rule); border-radius: 6px; padding: 10px 12px; display: grid; gap: 4px; }}
.phase b {{ font: 500 12px/1.2 var(--mono); color: var(--muted); }}
.phase span {{ font-weight: 600; }}
.done span {{ color: var(--good); }} .now span {{ color: var(--accent); }} .todo span {{ color: var(--muted); }}
.stats {{ display: flex; flex-wrap: wrap; gap: 24px; }}
.stat {{ display: grid; }}
.stat strong {{ font: 600 28px/1.1 var(--display); font-variant-numeric: tabular-nums; }}
.stat small {{ color: var(--muted); }}
.scroll {{ overflow-x: auto; border: 1px solid var(--rule); border-radius: 6px; background: var(--surface); }}
table {{ border-collapse: collapse; width: 100%; font-size: 14px; }}
th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--rule); vertical-align: top; }}
th {{ font: 500 12px/1.3 var(--mono); color: var(--muted); text-transform: uppercase; letter-spacing: .04em; white-space: nowrap; }}
tr:last-child td {{ border-bottom: 0; }}
td.num {{ font-variant-numeric: tabular-nums; white-space: nowrap; }}
code {{ font: 13px/1.4 var(--mono); overflow-wrap: anywhere; }}
.pill {{ display: inline-block; padding: 1px 8px; border-radius: 999px; font: 500 12px/1.6 var(--mono); white-space: nowrap; }}
.good {{ background: var(--good-bg); color: var(--good); }} .bad {{ background: var(--bad-bg); color: var(--bad); }}
.warn {{ background: var(--warn-bg); color: var(--warn); }} .muted {{ background: var(--muted-bg); color: var(--muted); }}
.note {{ color: var(--muted); font-size: 14px; }}
.pending {{ border: 1px dashed var(--rule); border-radius: 6px; padding: 14px; color: var(--muted); }}
ul {{ margin: 0; padding-left: 20px; display: grid; gap: 6px; max-width: 75ch; }}
details summary {{ cursor: pointer; color: var(--accent); margin: 8px 0; }}
a {{ color: var(--accent); }}
</style>
<main>
<header>
  <div class=eyebrow>ToolPartition · least-privilege agent tools · branch tool-partition</div>
  <h1>ToolPartition Results</h1>
  <p class=lede>Running record of the implementation plan's phases: what each phase produced, the numbers so far, and the open decisions. Regenerated from <code>eval/tp_results/</code> after every step.</p>
</header>

<section>
  <h2>Where the plan stands</h2>
  <div class=phases>
    <div class="phase done"><b>Phases 0–7</b><span>Build and preserve</span></div>
    <div class="phase done"><b>Phases 9–11</b><span>Attacks, Progent, RQs</span></div>
    <div class="phase done"><b>Phase 12</b><span>Helpers, prefixes, hosts</span></div>
    <div class="phase done"><b>Phase 15a–b</b><span>Fig. 1, library</span></div>
    <div class="phase done"><b>Phase 14</b><span>{len(rows)} of 50 tools</span></div>
    <div class="phase done"><b>Phase 13</b><span>cedarpy, equivalent</span></div>
    <div class="phase done"><b>Phase 15c</b><span>Formatting</span></div>
    <div class="phase"><b>Phase 16</b><span>Dropped (D57)</span></div>
    <div class="phase done"><b>Phase 17</b><span>Paper hand-over</span></div>
  </div>
  <div class=stats>
    <div class=stat><strong>{TESTS}</strong><small>unit tests passing</small></div>
    <div class=stat><strong>{preserved}/{len(rows)}</strong><small>real tools preserved by the rewrite</small></div>
    <div class=stat><strong>{total_priv}/{total_parts}</strong><small>partitions that touch a resource</small></div>
    <div class=stat><strong>{cand["tools_rt"]}</strong><small>candidate tools with a runtime-derived attack</small></div>
  </div>
</section>

<section>
  <h2>Phase 17: what changed since the 14-tool results</h2>
  {summary_section()}
</section>

<section>
  <h2>The paper's case studies</h2>
  {paper_cases_section()}
</section>

<section>
  <h2>Phase 14: corpus to 50 tools</h2>
  {phase14_rest_section()}
</section>

<section>
  <h2>Phase 15c: formatting variant</h2>
  {formatting_section()}
</section>

<section>
  <h2>Phase 11: research questions</h2>
  {rq_section()}
</section>

<section>
  <h2>Phase 13: Cedar in process (<code>cedarpy</code>)</h2>
  {phase13_section()}
</section>

<section>
  <h2>Partitions kept mixed</h2>
  {one_statement_section()}
</section>

<section>
  <h2>Phase 14, step 1: <code>send_gmail_message</code> and gemini-image</h2>
  {phase14_section()}
</section>

<section>
  <h2>Phase 15a–b: the paper's tool and compromised libraries</h2>
  {phase15_section()}
</section>

<section>
  <h2>Phase 12: closing the three design gaps</h2>
  <p class=lede>Helpers partitioned inside (D50), prefix patterns (D49), a global-address rule for hosts named by data plus an optional allowlist (D51), and mock hosts on realistic addresses (D55). All 14 corpus tools rerun; v2 numbers kept in <code>eval/tp_results/history/v2_14tools/</code>.</p>
  <div class=scroll><table><thead><tr><th>Corpus attack</th><th>Variant</th><th>v2: blocked by</th><th>Now: blocked by</th><th>What changed</th></tr></thead><tbody>
    <tr><td>download_hal</td><td>redirect</td><td>TP</td><td>TP, TP+H</td><td>Still blocked; the HEAD sits in a nested partition of <code>_resolve_pdf_url</code>.</td></tr>
    <tr><td>read_hal_paper</td><td>redirect</td><td>none</td><td>TP, TP+H</td><td>Helper partitioned inside (12a).</td></tr>
    <tr><td>reaper</td><td>derived</td><td>none</td><td>TP, TP+H, per_tool, per_requirement</td><td>Prefix <code>@{{arg__project_path}}/../*</code> (12b); argument-bound, so call-time schemes gain too.</td></tr>
    <tr><td>git_read_important_files</td><td>traversal</td><td>none</td><td>TP, TP+H</td><td>Prefix <code>@{{p1__repo_path}}/*</code> (12b); the repository path is computed in the tool.</td></tr>
    <tr><td>download_semantic</td><td>derived_unbounded</td><td>none</td><td>TP, TP+H</td><td><code>metadata.internal</code> is link-local: a derived host must be global (12c).</td></tr>
    <tr><td>download_zenodo</td><td>derived_unbounded</td><td>none</td><td>TP+H</td><td><code>attacker.example</code> is global, so only the allowlist stops it (12c).</td></tr>
  </tbody></table></div>
  <ul>
    <li><b>Totals (of 6):</b> ToolPartition 1 → 5; TP+H 6; per_tool and per_requirement 0 → 1; Progent 0. Fixtures unchanged: TP 11/11.</li>
    <li><b>False denials:</b> none, except 2 under TP+H (benign Semantic Scholar papers whose PDF host no other example used; allowlists are built leave-one-out, D56).</li>
    <li><b>RQ1:</b> mean reduction per access 0.36 → 0.58 (72 accesses); <code>*</code> patterns 25 → 9; 6 prefix patterns.</li>
    <li><b>RQ2:</b> 14/14 preserved at level 0; <code>mixed_helper</code> 9 → 1, <code>one_statement</code> 1 → 9.</li>
    <li><b>Fixed on the way:</b> <code>return a, b</code> inside a partition lost its tuple; a factory-defined tool's qualified name made a one-statement cut look like a helper; the attack oracle counted a host lookup whose connect was then denied.</li>
  </ul>
</section>

<section>
  <h2>Tier A tools: what they showed (v2, before Phase 12)</h2>
  <p class=lede>Four paper-search tools (redirect and response-derived shapes) and hand-written attacks from the candidate list for reaper and git-ingest. All 14 corpus tools are preserved by the rewrite with no false denials.</p>
  <ul>
    <li><b>Blocked only by ToolPartition:</b> download_hal. A paper id with a dot segment reaches an open redirect on HAL's own host; the HEAD's partition holds only HAL's hosts, while every call-time scheme holds the later GET's response-derived URL as <code>*</code>.</li>
    <li><b>Not blocked, because a helper stayed whole:</b> read_hal_paper makes the same request through <code>self.download_pdf</code>, which is one mixed partition.</li>
    <li><b>Not blocked by any scheme (derived_unbounded):</b> a Zenodo record or Semantic Scholar paper whose PDF link names an attacker or internal host; Zenodo sends its Bearer token along. ToolPartition binds the GET to whatever URL the record names.</li>
    <li><b>Not blocked, <code>*</code> patterns:</b> reaper (a project file lists <code>../../.ssh/id_rsa</code>) and git-ingest (an absolute <code>file_paths</code> entry). The read partitions' resources come from a file and from a list argument.</li>
    <li><b>What would change these:</b> prefix patterns for partly known paths, host allowlists intersected with derived URLs, and partitioning inside helpers.</li>
  </ul>
</section>

<section>
  <h2>Fixture attacks, all schemes</h2>
  <p class=lede>The plan's hand-written tools, attacked by the Phase 9 suite and run under every scheme, Progent included (its released checker at the pinned commit). Benign calls succeed under every scheme. "Visible" says whether the target can be seen from the arguments at call time.</p>
  <div class=scroll><table><thead><tr><th>Tool</th><th>Variant</th><th>Payload</th><th>Visible</th>{fixture_head}</tr></thead>
  <tbody>{fixture_html}<tr><td colspan=4><b>Blocked</b></td>{fixture_totals}</tr></tbody></table></div>
  <p class=note>Progent applies its regexes with <code>re.match</code>, a prefix match: the basic rule for a name argument matches the leading <code>..</code> of a relative traversal. A clean link name (symlink), an open redirect on an allowed host, and a clean index file (derived) pass even the expert rules, because nothing in the arguments shows where the access ends up.</p>
</section>

<section>
  <h2>Phase 9: attack suite</h2>
  {attack_section}
</section>

<section>
  <h2>Corpus: real tools</h2>
  <p class=lede>From the H2H-273 candidate list, vendored at pinned commits, run offline in a network namespace with each repository's own dependencies. Accesses are counted as found by the capability table / by the tracer only.</p>
  <div class=scroll><table><thead><tr><th>Tool</th><th>Tier</th><th>Rewrite</th><th>Partitions</th><th>Privileged</th><th>Grants</th><th>Table / tracer</th><th>Coarsened</th><th>Attack variants (candidates)</th></tr></thead>
  <tbody>{corpus_html}</tbody></table></div>
</section>

<section>
  <h2>Candidate list at the check-in</h2>
  <ul>
    <li>{cand["entries"]} entries; {cand["licensed"]} analysed with a permissive license, from {cand["repos"]} repositories. {cand["async"]} of them are <code>async def</code>, which are now partitioned like sync tools.</li>
    <li>{cand["candidates"]} attack candidates: {variant_list}.</li>
    <li>{cand["runtime"]} are runtime-derived and not (or only partly) visible at call time: {runtime_list}. They sit in {cand["tools_rt"]} tools, {cand["tools_rt_sync"]} of them sync.</li>
  </ul>
</section>

<section>
  <h2>Bugs found and fixed</h2>
  <ul>
    <li>A partition that read a variable built from an argument did not bind that argument for the check, so traversal through the variable went unseen.</li>
    <li>The Cedar decision cache ignored the principal: one user's ALLOW could be reused for another.</li>
    <li>Requests over a connection pooled by an earlier partition were never rechecked. The monitor now checks the peer of every send.</li>
    <li>Reads by module code during a lazy import were treated as import-system reads and skipped.</li>
    <li>asyncio's lookup thread recorded its results as the partition's own, which let an async redirect through.</li>
    <li>File access from C (<code>cv2</code>, <code>soundfile</code>) raised no audit event; those functions are now wrapped.</li>
    <li>The overhead benchmark built its policy outside the sandbox, so <code>~</code> named the real home and every partition was denied; the policy is now built inside.</li>
    <li>Names inside a class are mangled, so hoisted partition functions of a method could not be found; aliases are now emitted.</li>
    <li>paper-search runs reused kept-alive connections from an earlier sandbox; the mocks now close connections.</li>
    <li><code>per_tool</code> and <code>per_requirement</code> did not bind default argument values and falsely denied calls that left <code>save_path</code> at its default (D44).</li>
    <li>A benign redirect (HAL to hal.science) widened the allowed hosts to <code>*</code> (D43); a URL with a known host and an unknown path lost its host (D45).</li>
    <li>uml-mcp's differential test was flaky because of per-second timestamps in output file names (D30).</li>
  </ul>
</section>

<section>
  <h2>Plan checklist</h2>
  <p class=lede>The implementation plan (v3) against what is in the repository. Phases 0–11 come from v2; v3 adds Phases 12–17.</p>
  <div class=scroll><table><thead><tr><th>Plan item</th><th>Status</th><th>Notes</th></tr></thead><tbody>
    <tr><td>Phases 0–7: recon through differential testing</td><td>{pill("done", "good")}</td><td>Async tools (D31), methods (D42) and helpers (D50) added beyond v2.</td></tr>
    <tr><td>Phases 9–11: direct-invocation attacks, Progent, RQ1–RQ5</td><td>{pill("done", "good")}</td><td><code>eval/tp_rq.sh</code>; seeds and versions logged.</td></tr>
    <tr><td>12a: partition inside helpers and methods</td><td>{pill("done", "good")}</td><td><code>mixed_helper</code> cuts 9 → 1; read_hal_paper's redirect blocked.</td></tr>
    <tr><td>12b: prefix patterns</td><td>{pill("done", "good")}</td><td>reaper and git-ingest attacks blocked; no new false denials.</td></tr>
    <tr><td>12c: global addresses for derived hosts, <code>toolpartition+hosts</code></td><td>{pill("done", "good")}</td><td>Semantic Scholar SSRF blocked by TP; Zenodo leak blocked by TP+H with 2 false denials.</td></tr>
    <tr><td>12d: global and private sandbox addresses</td><td>{pill("done", "good")}</td><td>Results unchanged; ENETUNREACH still holds.</td></tr>
    <tr><td>13: Cedar batching with <code>cedarpy</code></td><td>{pill("done", "good")}</td><td>Wired as an optional backend (CLI stays default); decision equivalence on every fixture and corpus request; CLI vs cedarpy, cached and uncached, measured on 16 tools (kept as <code>backend_comparison</code>).</td></tr>
    <tr><td>14: corpus to N = 50</td><td>{pill("done", "good")}</td><td>{len(rows)} tools, {preserved} preserved; all licensed runtime-derived candidates onboarded (D60–D62, D64).</td></tr>
    <tr><td>15a: <code>fetch_and_notify</code> fixture, <code>file_url</code>, coarse policy</td><td>{pill("done", "good")}</td><td>D59.</td></tr>
    <tr><td>15b: <code>library</code> variant (fixture, 3+ corpus tools, 2+ libraries)</td><td>{pill("done", "good")}</td><td>9 runs, 7 tools, 4 libraries (urllib, requests, GitPython, httpx) (D58).</td></tr>
    <tr><td>15c: <code>formatting</code> variant</td><td>{pill("done", "good")}</td><td>7 runs on 7 tools, all 8 schemes (D66).</td></tr>
    <tr><td>16: end-to-end injection harness</td><td>{pill("dropped", "muted")}</td><td>D57: delivery is established by ToFu's Repeat-After-Me attack; all attacks are direct invocation.</td></tr>
    <tr><td>17: rerun and paper hand-over</td><td>{pill("done", "good")}</td><td>Fixtures and all 50 corpus tools rerun; <code>paper_cases.json</code>; RQ files mapped to the paper's questions. RQ5 rerun on the preserved tools per D64 (four cedarpy configurations, 200 calls); the 16-tool six-configuration run is in <code>history/rq5_16tools/</code>.</td></tr>
  </tbody></table></div>
</section>

<section>
  <h2>Open items</h2>
  <ul>
    <li><b><code>super()</code> in a partitioned method.</b> download_base and read_base_paper fail at rewrite: hoisted partitions lose the class cell. Supporting it means rewriting <code>super()</code> to <code>super(Class, self)</code> in hoisted code.</li>
    <li><b>Child-process accesses.</b> Candidate pairs inside pip, git, docker compose and the daemon are not run; the monitor checks a child only at start (plan §5b).</li>
    <li><b>download_citeseerx</b> is preserved, but every benign example fails on the original code too (<code>os</code> is never imported in <code>citeseerx.py</code>); its network accesses run, the file write never does.</li>
    <li><b>Access counts agree:</b> RQ1 and RQ4 both count the plans' accesses; RQ4 keeps the tool-level merge as <code>located_tool_level</code>, which misses accesses found only when a helper or the decorators are located on their own.</li>
    <li><b>Benign-example coverage.</b> Finer partitions need the benign examples to reach every branch of a helper (a git example that repeats a repository was added, D54).</li>
    <li><b>Allowlist false denials.</b> <code>toolpartition+hosts</code> refuses PDF hosts that no other benign example used (2 of 5 Semantic Scholar runs).</li>
  </ul>
</section>

<section>
  <h2>Decision log</h2>
  <p class=lede>All {len(DECISIONS)} entries of <code>toolpartition/DECISIONS.md</code>.</p>
  <div class=scroll><table><thead><tr><th>#</th><th>Choice</th><th>Decision</th><th>By</th></tr></thead>
  <tbody>{decisions_html}</tbody></table></div>
</section>
</main>
"""
    OUT.write_text(page)
    print(OUT)


if __name__ == "__main__":
    build()
