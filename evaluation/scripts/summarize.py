"""Score the paired runs and compare the medians with the A4 targets.

    python evaluation/scripts/summarize.py [--host windows]

Reads evaluation/runs/ and writes evaluation/runs/summary-<host>.md and
summary-<host>.json. Each ProofTrail run is read three ways (readers.py), so
the tables show eviSeal, B0, B1 and B2 side by side (#46).

For each stage, tool and reader (A4 Appendix B.4 and section 5.4): correct
decisions out of the cases tested; false accepts over the cases expected Hold
or Reject; false rejects over the cases expected Accept; unexpected holds;
rejections of cases expected Hold. A scenario counts once: its decision when
every repetition agrees, otherwise "varies", which is never correct and is
listed. Unsupported cases, cases not run, early stops, verifier errors and
setup failures are listed apart and never scored.

A ProofTrail run with no JSON report (T4's refusal) is an early stop for B0,
B1 and B2, as posted on #46. "B0, A3 count" gives A3's figure as well, with
those runs counted as Reject. B2's rule 2 leaves ProofTrail's anchor events
out of the unsigned events, and the summary says why (READERS_NOTE).

Next to A4's rates each table gives A3's outcome categories (A3
harness/summarize.py): correct, incorrect_acceptance, incorrect_rejection,
unexpected_hold, other_mismatch, and inconsistent for a scenario whose
repetitions disagree.

Timings: the median verify time of each tool over the scenarios both ran, and
the ratio against the target of at most 2x the baseline. The performance runs
(perf_pairs.py) add intake, indexing, export and verify by input size, peak
verifier memory and ZIP overhead. Budget misses are reported as they are.
Each ratio states its timing scope (SCOPE, as agreed on #46): verify is like
for like, while intake and export compare eviSeal's function time with
ProofTrail's CLI time.

The performance section records the #75 decisions: eviSeal's PF work files
sit inside its container as ProofTrail's do, so export and verify are measured
the same way (PERF_CONDITIONS); where the synthetic PF inputs come from
(PERF_INPUTS); the one cost optimization A4 5.4 allows before the freeze, with
the verify times before and after it (OPTIMIZATION); and the measured cause of
any small-input verify miss (MISS_CAUSES).

A table lists the twelve scenarios A4 Appendix B.3 made from A3's ten
mismatches (A3_CONDITIONS): for eviSeal and each ProofTrail reader, which ran
and whether each matched its expected label, with the reason for any that did
not run (#76).

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 sections 5.2 to 5.4 and Appendix B.4, issue #46
"""

import argparse
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any, Final

from common import RUNS, SCENARIOS_CSV, read_json, rows, write_json
from readers import READERS, ProofTrailRun, b0, completed, read_report

DECISION_BY_EXIT: Final = {0: "Accept", 3: "Hold", 4: "Reject"}
RECEIPT_BY_EXIT: Final = {0: "Valid receipt", 4: "Invalid receipt"}
# Catalogue outcomes of the release and retry stages, as decisions.
EXPECTED_AS_DECISION: Final = {"Prior result": "Accept", "Reject conflict": "Reject"}
TARGET_RATIO: Final = 2.0
TARGET_INDEX_S: Final = 10.0
TARGET_PEAK_KIB: Final = 256 * 1024
TARGET_OVERHEAD_BYTES: Final = 64 * 1024
VARIES: Final = "varies"
B0_A3: Final = "B0, A3 count"
READERS_NOTE: Final = (
    "B2's rule 2 rejects a package whose custody/events.jsonl has an event with no "
    "signature, other than an anchor event with actor system. Anchors are left out "
    "because ProofTrail writes them unsigned itself and offers no way to sign them, as "
    "A3's output shows: pt-verify counts them as unsigned and still marks Event "
    "signatures VALID, and every second export of a case carries one (#46)."
)
# A4 Appendix B.3: A3's ten mismatches as 12 of the 51 scenarios (#76).
A3_CONDITIONS: Final = (
    "P1",
    "P2a",
    "P2b",
    "P3",
    "P4",
    "P5",
    "P6",
    "A1",
    "A2",
    "A4",
    "I1a",
    "I1b",
)
CONDITION_COLUMNS: Final = {
    "eviSeal": "eviSeal",
    "B0": "ProofTrail B0",
    "B1": "ProofTrail B1",
    "B2": "ProofTrail B2",
}
# Run statuses of a scenario a tool did not run on purpose; the run gives the reason.
NOT_RUN_STATUSES: Final = {"no input", "unsupported", "not run"}
NOT_RUN: Final = "Not run"
# Agreed on #75 (issuecomment-7509336143).
PERF_CONDITIONS: Final = (
    "Both tools keep their PF work files inside their own container: eviSeal's "
    "N1, exported ZIP, receiver files and store, as ProofTrail's vault, so export "
    "and verify are measured the same way for both (A4 section 5.2)."
)
# Faisal's answer on the PF seed (8 December): reuse fixtures/synthetic.py.
PERF_INPUTS: Final = (
    "The 1K, 8M and 128M inputs are the synthetic files of fixtures/synthetic.py, "
    "written from its fixed seed and checked against its pinned SHA-256, so every "
    "repetition and host reads the same bytes. The PF dry runs before this change, "
    "including both columns of the table below, used random bytes made once per "
    "work folder."
)
OPTIMIZATION: Final = {
    "change": (
        "eviseal.Dockerfile compiles the standard library's bytecode at build time, "
        "so a new container no longer compiles it on its first Python start. "
        "eviSeal's code is not changed."
    ),
    "rule": "The one cost optimization A4 section 5.4 allows before the freeze (#75).",
    "effect": (
        "A new container's CLI start fell from about 0.6 s to 0.28 s, about 0.36 s "
        "per verify, measured apart from the work-file fix (#75)."
    ),
    "both_fixes": (
        "The verify times below include both #75 changes: this optimization and the "
        "work-file fix described above. Most of the drop at 128 MiB and DFR-15 "
        "comes from the work-file fix, which is a measurement fix, not this "
        "optimization."
    ),
    "before": "PF dry run on main at 2cdb3a2, one repetition, Windows",
    "after": "PF dry run with both changes, source df05678, one repetition, Windows",
    "verify_before_s": {"1K": 0.828, "8M": 0.953, "128M": 3.209, "cfreds": 6.910},
    "verify_after_s": {"1K": 0.258, "8M": 0.275, "128M": 0.749, "cfreds": 1.519},
}
# The cause of a small-input verify miss, as measured on #75: reported with the miss.
START_UP: Final = (
    "interpreter start-up and imports, about 0.2 s, against ProofTrail's compiled "
    "binary (pt-verify, Rust)"
)
MISS_CAUSES: Final = {("1K", "verify"): START_UP, ("8M", "verify"): START_UP}
# What each timed ratio compares (#46).
SCOPE: Final = {
    "verify": "like for like: both are CLI runs",
    "intake": "eviSeal's function time against ProofTrail's CLI time",
    "export": "eviSeal's function time against ProofTrail's CLI time",
}
A3_CATEGORIES: Final = (
    "correct",
    "incorrect_acceptance",
    "incorrect_rejection",
    "unexpected_hold",
    "other_mismatch",
    "inconsistent",
)
# Release and receipt outcomes as decisions, for A3's categories.
AS_A3_DECISION: Final = {
    "Release blocked": "Reject",
    "Released": "Accept",
    "Valid receipt": "Accept",
    "Invalid receipt": "Reject",
}


def eviseal_decision(run: dict[str, Any], measure: dict[str, Any]) -> tuple[str | None, str]:
    """EviSeal's decision for one run, or None with the reason it has none."""
    if run.get("status") != "ran":
        return None, str(run.get("status"))
    if run["stage"] == "sender":  # A3: the outcome eviseal_export.py recorded
        outcome = measure.get("outcome")
        return (outcome, "ran") if outcome in SCORED_STATUSES_SENDER else (None, "export error")
    code = measure.get("exit_code")
    table = RECEIPT_BY_EXIT if run["stage"] == "receipt" else DECISION_BY_EXIT
    if code in table:
        return table[code], "ran"
    return None, "verifier error"


def prooftrail_decisions(
    run: dict[str, Any], measure: dict[str, Any], folder: Path
) -> dict[str, tuple[str | None, str]]:
    """ProofTrail's decision under each reader, or None with the reason."""
    names = [*READERS, B0_A3]
    if run.get("status") != "ran":
        return {name: (None, str(run.get("status"))) for name in names}
    if run["stage"] == "sender":
        released = "Release blocked" if measure.get("exit_code") == 2 else "Released"
        return dict.fromkeys(names, (released, "ran"))
    pt_run = ProofTrailRun(
        measure.get("exit_code"),
        read_report(folder / "report.json"),
        run.get("package_case"),
        run.get("unsigned_events"),
        str(run.get("expected_case")),
    )
    decisions: dict[str, tuple[str | None, str]] = {}
    for name, reader in READERS.items():
        decision = reader(pt_run) if completed(pt_run) else None
        decisions[name] = (decision, "ran") if decision is not None else (None, "early stop")
    decisions[B0_A3] = (b0(pt_run), "ran")
    return decisions


def a3_category(expected: str, result: str) -> str:
    """A3's classification of one scenario (A3 harness/summarize.py, classify)."""
    if result == VARIES:
        return "inconsistent"
    actual = AS_A3_DECISION.get(result, result)
    expected = AS_A3_DECISION.get(expected, expected)
    if actual == expected:
        return "correct"
    if actual == "Accept":
        return "incorrect_acceptance"
    if expected == "Accept" and actual == "Reject":
        return "incorrect_rejection"
    if actual == "Hold":
        return "unexpected_hold"
    return "other_mismatch"


def collect(host: str) -> dict[str, Any]:
    """Every decision and timing, by scenario and by tool or reader."""
    decisions: dict[tuple[str, str], dict[str, Any]] = {}
    timings: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    peaks: dict[str, list[int]] = defaultdict(list)
    for path in sorted(RUNS.glob(f"*/*/rep*/*/{host}/run.json")):
        if path.parts[-6] == "pf":
            continue
        run = read_json(path)
        folder = path.parent
        measure = read_json(folder / "measure.json") if (folder / "measure.json").exists() else {}
        if run["tool"] == "eviseal":
            per_reader = {"eviSeal": eviseal_decision(run, measure)}
        else:
            per_reader = prooftrail_decisions(run, measure, folder)
        for name, (decision, status) in per_reader.items():
            entry = decisions.setdefault(
                (run["scenario"], name),
                {"stage": run["stage"], "expected": run["expected"], "runs": {}},
            )
            entry["runs"][run["rep"]] = decision if decision is not None else status
            if decision is None and run.get("reason"):
                entry.setdefault("reasons", {})[status] = str(run["reason"])
        if run.get("status") == "ran" and measure.get("step") == "verify":
            timings[run["scenario"]][run["tool"]].append(float(measure["wall_s"]))
            if measure.get("max_rss_kb") is not None:
                peaks[run["tool"]].append(int(measure["max_rss_kb"]))
    return {"decisions": decisions, "timings": timings, "peaks": peaks}


def scenario_result(runs: dict[int, str]) -> str:
    """The scenario's single result: the agreed value, or VARIES."""
    values = set(runs.values())
    return values.pop() if len(values) == 1 else VARIES


SCORED_STATUSES: Final = {"Accept", "Hold", "Reject", "Valid receipt", "Invalid receipt"}
SCORED_STATUSES_SENDER: Final = {"Release blocked", "Released"}


def score(
    decisions: dict[tuple[str, str], dict[str, Any]], groups: dict[str, str]
) -> dict[str, Any]:
    """Scores and lists per stage and per tool or reader."""
    table: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for (scenario, name), entry in sorted(decisions.items()):
        stage = entry["stage"]
        expected = EXPECTED_AS_DECISION.get(entry["expected"], entry["expected"])
        result = scenario_result(entry["runs"])
        bucket = table[stage].setdefault(
            name,
            {
                "tested": 0,
                "correct": 0,
                "expected_hold_or_reject": 0,
                "false_accepts": [],
                "expected_accept": 0,
                "false_rejects": [],
                "unexpected_holds": [],
                "held_cases_rejected": [],
                "varies": [],
                "by_group": defaultdict(lambda: [0, 0]),
                "a3_categories": dict.fromkeys(A3_CATEGORIES, 0),
                "not_scored": defaultdict(list),
                "rows": [],
            },
        )
        bucket["rows"].append((scenario, entry["expected"], result))
        decided = result in SCORED_STATUSES | SCORED_STATUSES_SENDER or result == VARIES
        if not decided:
            bucket["not_scored"][result].append(scenario)
            continue
        bucket["tested"] += 1
        bucket["a3_categories"][a3_category(expected, result)] += 1
        group = groups.get(scenario, stage)
        bucket["by_group"][group][1] += 1
        if result == expected:
            bucket["correct"] += 1
            bucket["by_group"][group][0] += 1
        if result == VARIES:
            bucket["varies"].append(scenario)
        if expected in {"Hold", "Reject"}:
            bucket["expected_hold_or_reject"] += 1
            if result == "Accept":
                bucket["false_accepts"].append(scenario)
        if expected == "Accept":
            bucket["expected_accept"] += 1
            if result == "Reject":
                bucket["false_rejects"].append(scenario)
        if expected in {"Accept", "Reject"} and result == "Hold":
            bucket["unexpected_holds"].append(scenario)
        if expected == "Hold" and result == "Reject":
            bucket["held_cases_rejected"].append(scenario)
    return table


def a3_conditions(
    decisions: dict[tuple[str, str], dict[str, Any]], expected: dict[str, str]
) -> list[dict[str, Any]]:
    """The twelve A3-condition scenarios: per tool or reader, what ran and if it matched."""
    table = []
    for scenario in A3_CONDITIONS:
        row: dict[str, Any] = {"scenario": scenario, "expected": expected.get(scenario)}
        for name in CONDITION_COLUMNS:
            entry = decisions.get((scenario, name))
            if entry is None:
                row[name] = {"result": NOT_RUN, "matched": None, "reason": "no run recorded"}
                continue
            result = scenario_result(entry["runs"])
            reason = entry.get("reasons", {}).get(result)
            if result in SCORED_STATUSES or result == VARIES:
                label = EXPECTED_AS_DECISION.get(entry["expected"], entry["expected"])
                row[name] = {"result": result, "matched": result == label, "reason": None}
            elif result in NOT_RUN_STATUSES:
                row[name] = {"result": NOT_RUN, "matched": None, "reason": reason or result}
            else:  # ran without a decision: an early stop or a setup failure
                row[name] = {"result": result, "matched": None, "reason": reason}
        table.append(row)
    return table


def condition_lines(conditions: list[dict[str, Any]]) -> list[str]:
    """The A3-condition table as Markdown."""
    out = [
        "## The twelve A3-condition scenarios (A4 Appendix B.3)",
        "",
        "Which ones ran, and whether each matched its expected label.",
        "",
        "| Scenario | Expected | " + " | ".join(CONDITION_COLUMNS.values()) + " |",
        "| --- | --- |" + " --- |" * len(CONDITION_COLUMNS),
    ]
    for row in conditions:
        cells = []
        for name in CONDITION_COLUMNS:
            cell = row[name]
            if cell["matched"] is not None:
                cells.append(f"{cell['result']}, {'matched' if cell['matched'] else 'not matched'}")
            elif cell["reason"]:
                cells.append(f"{cell['result']}: {cell['reason']}")
            else:
                cells.append(cell["result"])
        out.append(f"| {row['scenario']} | {row['expected']} | " + " | ".join(cells) + " |")
    out.append("")
    for name, title in CONDITION_COLUMNS.items():
        ran = [row for row in conditions if row[name]["matched"] is not None]
        matched = sum(1 for row in ran if row[name]["matched"])
        out.append(f"- {title}: {len(ran)} of {len(conditions)} ran, {matched} matched their label")
    out.append("")
    return out


def timing_summary(collected: dict[str, Any]) -> dict[str, Any]:
    """Median verify times over the scenarios both tools ran, and peak memory."""
    paired = [
        scenario
        for scenario, tools in collected["timings"].items()
        if tools.get("eviseal") and tools.get("prooftrail")
    ]
    medians = {}
    for tool in ("eviseal", "prooftrail"):
        values = [v for s in paired for v in collected["timings"][s][tool]]
        medians[tool] = statistics.median(values) if values else None
    ratio = (
        medians["eviseal"] / medians["prooftrail"]
        if medians["eviseal"] and medians["prooftrail"]
        else None
    )
    peak = {tool: max(values) for tool, values in collected["peaks"].items() if values}
    return {
        "paired_scenarios": sorted(paired),
        "verify_median_s": medians,
        "verify_ratio": ratio,
        "verify_ratio_scope": SCOPE["verify"],
        "verify_ratio_target": TARGET_RATIO,
        "verify_ratio_met": ratio is not None and ratio <= TARGET_RATIO,
        "peak_verifier_kib": peak,
        "peak_target_kib": TARGET_PEAK_KIB,
        "peak_met": peak.get("eviseal") is not None and peak["eviseal"] <= TARGET_PEAK_KIB,
    }


def perf_summary(host: str) -> dict[str, Any]:
    """Medians per input size, tool and phase from the performance runs."""
    phases: dict[str, dict[str, dict[str, list[float]]]] = defaultdict(
        lambda: defaultdict(lambda: defaultdict(list))
    )
    extra: dict[str, dict[str, dict[str, list[float]]]] = defaultdict(
        lambda: defaultdict(lambda: defaultdict(list))
    )
    for path in sorted((RUNS / "pf").glob(f"*/rep*/*/{host}/measure.json")):
        label, tool = path.parts[-5], path.parts[-3]
        measure = read_json(path)
        for phase, values in measure.get("phases", {}).items():
            if values.get("exit_code", 0) == 0:
                phases[label][tool][phase].append(float(values["wall_s"]))
                if phase == "verify" and values.get("max_rss_kb") is not None:
                    extra[label][tool]["verify_peak_kib"].append(float(values["max_rss_kb"]))
        for key in ("zip_overhead_bytes", "zip_bytes"):
            if measure.get(key) is not None:
                extra[label][tool][key].append(float(measure[key]))
    result: dict[str, Any] = {}
    for label, tools in phases.items():
        result[label] = {}
        for tool, by_phase in tools.items():
            row = {phase: statistics.median(v) for phase, v in by_phase.items()}
            row |= {key: statistics.median(v) for key, v in extra[label][tool].items()}
            row["runs"] = max((len(v) for v in by_phase.values()), default=0)
            result[label][tool] = row
    return result


def perf_checks(perf: dict[str, Any]) -> list[str]:
    """One line per A4 performance target and input size, met or missed."""
    pairs = {"intake": "acquire", "export": "export", "verify": "verify"}
    lines = []
    for label, tools in sorted(perf.items()):
        ours, base = tools.get("eviseal", {}), tools.get("prooftrail", {})
        for phase, baseline_phase in pairs.items():
            if phase in ours and baseline_phase in base and base[baseline_phase] > 0:
                ratio = ours[phase] / base[baseline_phase]
                met = "met" if ratio <= TARGET_RATIO else "MISSED"
                cause = MISS_CAUSES.get((label, phase)) if met == "MISSED" else None
                lines.append(
                    f"- {label} {phase}: {ours[phase]:.3f} s against {base[baseline_phase]:.3f} s, "
                    f"{ratio:.1f}x (target at most {TARGET_RATIO:g}x): {met}. "
                    f"Scope: {SCOPE[phase]}" + (f". Budget miss; cause: {cause}" if cause else "")
                )
        if "indexing" in ours:
            met = "met" if ours["indexing"] <= TARGET_INDEX_S else "MISSED"
            lines.append(f"- {label} indexing: {ours['indexing']:.3f} s (target 10 s): {met}")
        if "receipt_signing" in ours:
            signing = ours["receipt_signing"] * 1000
            lines.append(f"- {label} receipt signing: {signing:.2f} ms (no target)")
        if "verify_peak_kib" in ours:
            met = "met" if ours["verify_peak_kib"] <= TARGET_PEAK_KIB else "MISSED"
            lines.append(
                f"- {label} peak verifier memory: {ours['verify_peak_kib'] / 1024:.1f} MiB "
                f"(target 256 MiB): {met}"
            )
        if "zip_overhead_bytes" in ours:
            met = "met" if ours["zip_overhead_bytes"] <= TARGET_OVERHEAD_BYTES else "MISSED"
            lines.append(
                f"- {label} ZIP overhead: {ours['zip_overhead_bytes']:,.0f} bytes "
                f"(target 64 KiB): {met}"
            )
    return lines


def optimization_lines() -> list[str]:
    """The one cost optimization, its own effect, and verify before and after both #75 changes."""
    out = ["### The one cost optimization (A4 section 5.4)", ""]
    out += [str(OPTIMIZATION["rule"]), "", str(OPTIMIZATION["change"]), ""]
    out += [f"Its own effect: {OPTIMIZATION['effect']}", "", str(OPTIMIZATION["both_fixes"]), ""]
    out += ["| Input | Verify before both changes | Verify after both changes |"]
    out.append("| --- | --- | --- |")
    for label, before in OPTIMIZATION["verify_before_s"].items():
        after = OPTIMIZATION["verify_after_s"][label]
        out.append(f"| {label} | {before:.3f} s | {after:.3f} s |")
    out += ["", f"Before: {OPTIMIZATION['before']}. After: {OPTIMIZATION['after']}.", ""]
    return out


def markdown(
    host: str,
    table: dict[str, Any],
    conditions: list[dict[str, Any]],
    timing: dict[str, Any],
    perf: dict[str, Any],
) -> str:
    """The summary as Markdown for the report."""
    out = [f"# SAE-8 paired runs: {host}", "", READERS_NOTE, ""]
    for stage, tools in sorted(table.items()):
        out += [f"## Stage: {stage}", ""]
        out += [
            "| Tool or reader | Correct | False accepts | False rejects | Unexpected holds "
            "| Held cases rejected | Varies |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for name, b in tools.items():
            out.append(
                f"| {name} | {b['correct']} of {b['tested']} "
                f"| {len(b['false_accepts'])} of {b['expected_hold_or_reject']} "
                f"| {len(b['false_rejects'])} of {b['expected_accept']} "
                f"| {len(b['unexpected_holds'])} | {len(b['held_cases_rejected'])} "
                f"| {len(b['varies'])} |"
            )
        out += ["", "A3's outcome categories, one per scenario (A3 harness/summarize.py):", ""]
        out += [
            "| Tool or reader | " + " | ".join(A3_CATEGORIES) + " |",
            "| --- |" + " --- |" * len(A3_CATEGORIES),
        ]
        for name, b in tools.items():
            counts = " | ".join(str(b["a3_categories"][key]) for key in A3_CATEGORIES)
            out.append(f"| {name} | {counts} |")
        out.append("")
        for name, b in tools.items():
            details = [
                f"{label}: {', '.join(cases)}"
                for label, cases in (
                    ("false accepts", b["false_accepts"]),
                    ("false rejects", b["false_rejects"]),
                    ("unexpected holds", b["unexpected_holds"]),
                    ("held cases rejected", b["held_cases_rejected"]),
                    ("varies", b["varies"]),
                    *sorted(b["not_scored"].items()),
                )
                if cases
            ]
            if details:
                out.append(f"- {name}: " + "; ".join(details))
        out.append("")
    out += condition_lines(conditions)
    out += ["## Verify time and memory", ""]
    medians = timing["verify_median_s"]
    if timing["verify_ratio"] is not None:
        met = "met" if timing["verify_ratio_met"] else "MISSED"
        out.append(
            f"- Median verify time over {len(timing['paired_scenarios'])} paired scenarios: "
            f"eviSeal {medians['eviseal']:.3f} s, ProofTrail {medians['prooftrail']:.3f} s, "
            f"{timing['verify_ratio']:.1f}x (target at most {TARGET_RATIO:g}x): {met}. "
            f"Scope: {SCOPE['verify']}"
        )
    for tool, peak in sorted(timing["peak_verifier_kib"].items()):
        out.append(f"- Peak verifier memory, {tool}: {peak / 1024:.1f} MiB")
    out.append("")
    if perf:
        out += ["## Performance runs (medians)", "", PERF_CONDITIONS, "", PERF_INPUTS, ""]
        out += [*perf_checks(perf), ""]
        out += optimization_lines()
    return "\n".join(out)


def main() -> None:
    """Write the summary for one host."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--host", default="windows")
    host = parser.parse_args().host
    catalogue = rows(SCENARIOS_CSV)
    groups = {row["id"]: row["group"] for row in catalogue}
    collected = collect(host)
    table = score(collected["decisions"], groups)
    conditions = a3_conditions(
        collected["decisions"], {row["id"]: row["expected"] for row in catalogue}
    )
    timing = timing_summary(collected)
    perf = perf_summary(host)
    text = markdown(host, table, conditions, timing, perf)
    (RUNS / f"summary-{host}.md").write_text(text, encoding="utf-8", newline="\n")
    write_json(
        RUNS / f"summary-{host}.json",
        {
            "scores": {
                stage: {
                    name: {k: v for k, v in b.items() if k not in {"by_group", "not_scored"}}
                    | {"by_group": dict(b["by_group"]), "not_scored": dict(b["not_scored"])}
                    for name, b in tools.items()
                }
                for stage, tools in table.items()
            },
            "a3_conditions": conditions,
            "timing": timing,
            "performance": perf,
            "performance_conditions": PERF_CONDITIONS,
            "performance_inputs": PERF_INPUTS,
            "optimization": OPTIMIZATION,
        },
    )
    print(text)


if __name__ == "__main__":
    main()
