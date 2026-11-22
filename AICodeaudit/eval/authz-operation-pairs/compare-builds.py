"""Aggregate six independently scored root-cause reports using the registered H-series rules."""
import argparse
from collections import Counter
import json
import math
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from root_cause_artifacts import read_document
from root_cause_eval import VERSION, digest, require


def wilson(successes, total, z=1.959963984540054):
    if not total:
        return None
    p = successes / total
    scale = 1 + z * z / total
    center = (p + z * z / (2 * total)) / scale
    radius = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / scale
    return [max(0, center - radius), min(1, center + radius)]


def majority(labels):
    label, count = Counter(labels).most_common(1)[0]
    return label if count >= 2 else "INCONSISTENT"


def index_report(report):
    require(report.get("schemaVersion") == VERSION, "ROOT_CAUSE_SCORE_REQUIRED")
    cases = {row["caseId"]: row for row in report["cases"]}
    require(cases and len(cases) == len(report["cases"]), "CASE_POPULATION_REQUIRED")
    population = {}
    for key, case in cases.items():
        roots = tuple(sorted(row["rootId"] for row in case["rootDetails"]))
        population[key] = (case["pairId"], case["variant"], case["language"], roots)
    return population, cases


def measured(values, success):
    votes = [majority(row) for row in values]
    total = len(votes)
    hits = votes.count(success)
    rates = [sum(row[index] == success for row in values) / total for index in range(3)] if total else []
    return dict(denominator=total, perRun=rates, macroMean=sum(rates) / 3 if rates else None,
                majorityCounts=dict(Counter(votes)), majoritySuccess=hits, wilson95=wilson(hits, total))


def summarize(cases, population):
    outcomes = {identity: [run[identity]["outcome"] for run in cases] for identity in population}
    roots, safe, pairs = [], [], {}
    for identity, (pair_id, variant, language, root_ids) in population.items():
        pairs.setdefault(pair_id, {})[variant] = identity
        if not root_ids:
            safe.append(outcomes[identity])
        for root in root_ids:
            labels = []
            for run in cases:
                case = run[identity]
                hit = any(item["rootId"] == root and item["matched"] for item in case["rootDetails"])
                labels.append("HIT" if hit else case["outcome"] if case["outcome"] in
                              {"FAILED", "NOT_EXECUTED", "UNRESOLVED"} else "MISS")
            roots.append(labels)
    paired = []
    for variants in pairs.values():
        require(set(variants) in ({"control", "fixed"}, {"vulnerable", "fixed"}), "INCOMPLETE_PAIR")
        first = variants.get("control", variants.get("vulnerable"))
        expected = "SAFE" if "control" in variants else "HIT"
        paired.append(["PASS" if left == expected and right == "SAFE" else "FAIL"
                       for left, right in zip(outcomes[first], outcomes[variants["fixed"]])])
    unresolved = [[label if label in {"FAILED", "UNRESOLVED", "NOT_EXECUTED"} else "ASSESSED" for label in labels]
                  for labels in outcomes.values()]
    open_rates = [sum(labels[i] != "ASSESSED" for labels in unresolved) / len(unresolved) for i in range(3)]
    return dict(openRate=dict(perRun=open_rates, macroMean=sum(open_rates) / 3),
                rootRecall=measured(roots, "HIT"), safeFalsePositiveRate=measured(safe, "FP"),
                pairSuccess=measured(paired, "PASS"),
                caseMajorities={identity: majority(labels) for identity, labels in outcomes.items()},
                perRunOutcomes=[dict(Counter(labels[i] for labels in outcomes.values())) for i in range(3)])


def compare(baseline, candidate):
    reports = baseline + candidate
    require(len(baseline) == len(candidate) == 3, "THREE_RUNS_PER_BUILD_REQUIRED")
    populations, cases = zip(*(index_report(report) for report in reports))
    require(all(pop == populations[0] for pop in populations), "CASE_POPULATIONS_DIFFER")
    truth = reports[0]["bindings"]["truthSha256"]
    require(digest(truth) and all(report["bindings"]["truthSha256"] == truth for report in reports), "TRUTH_DIFFERS")
    require(len({r["evaluationMode"] for r in reports}) == 1, "EVALUATION_MODE_DIFFERS")
    identities = [r["bindings"]["runsSha256"] for r in reports]
    require(all(digest(key) for key in identities) and len(set(identities)) == 6, "DISTINCT_RUN_EXPORTS_REQUIRED")
    for key in ("modelFingerprint", "budgetDigest"):
        require(baseline[0]["configuration"][key] == candidate[0]["configuration"][key], "MODEL_OR_BUDGET_DIFFERS")
    for group in (baseline, candidate):
        require(all(r["configuration"] == group[0]["configuration"] for r in group), "WITHIN_BUILD_CONFIGURATION_CHANGED")
    strata = {}
    for lang in ["all"] + sorted({row[2] for row in populations[0].values()}):
        selected = {key: row for key, row in populations[0].items() if lang == "all" or row[2] == lang}
        before, after = summarize(cases[:3], selected), summarize(cases[3:], selected)
        gain = {}
        for metric in ("rootRecall", "safeFalsePositiveRate", "pairSuccess"):
            left, right = before[metric], after[metric]
            if not left["denominator"]:
                gain[metric] = None
                continue
            # Bonferroni simultaneous Wilson intervals give a conservative majority-rate contrast.
            a, b = [wilson(row["majoritySuccess"], row["denominator"], 2.241402727604947)
                    for row in (left, right)]
            gain[metric] = dict(macroDifference=right["macroMean"] - left["macroMean"],
                                majorityDifferenceInterval95=[b[0] - a[1], b[1] - a[0]])
        for result in (before, after):
            for metric, target, upper in (("rootRecall", 0.85, False), ("safeFalsePositiveRate", 0.05, True),
                                         ("pairSuccess", 0.80, False)):
                measured_rate = result[metric]
                interval = measured_rate["wilson95"]
                if interval is not None:
                    estimate = measured_rate["macroMean"]
                    measured_rate["sampleMeetsTarget"] = estimate <= target if upper else estimate >= target
                    measured_rate["intervalMeetsTarget"] = interval[1] <= target if upper else interval[0] >= target
            result["openRate"]["sampleMeetsTarget"] = result["openRate"]["macroMean"] <= 0.15
        strata[lang] = dict(baseline=before, candidate=after, gain=gain)
    return dict(truthSha256=truth, evaluationMode=reports[0]["evaluationMode"], runDigests=identities, strata=strata)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", nargs=3, required=True)
    parser.add_argument("--candidate", nargs=3, required=True)
    args = parser.parse_args()
    print(json.dumps(compare([read_document(Path(p)) for p in args.baseline],
                             [read_document(Path(p)) for p in args.candidate]), indent=2))
