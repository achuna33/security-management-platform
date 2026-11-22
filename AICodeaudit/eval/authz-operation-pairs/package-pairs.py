"""Package H01–H12 archives with isolated root-cause truth for blinded review."""
import argparse
import ast
import importlib.util
import json
from pathlib import Path
import sys

import jpa_cases

DIRECTORY = Path(__file__).resolve().parent
sys.path.insert(0, str(DIRECTORY.parent))
from root_cause_artifacts import sha256
from root_cause_eval import validate_truth


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, DIRECTORY.parent / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


python_cases = load_script("generate-authz-operation-pairs")
archive = load_script("package-root-cause-corpus").source_archive

POLICIES = {
    "H01": ("OBJECT", "Private records require ownership within the actor's tenant."),
    "H02": ("TENANT", "Records are visible only within the actor's tenant."),
    "H03": ("OBJECT", "The affected record must be the record on which ownership was checked."),
    "H04": ("OBJECT", "A child must belong to the parent for which access was granted."),
    "H05": ("IDENTITY", "Ownership checks use the authenticated actor established on entry."),
    "H06": ("OBJECT", "The operation requires an affirmative ownership check."),
    "H07": ("OBJECT", "Authorization must hold for the final target after assignment."),
    "H08": ("OBJECT", "Every affected record must belong to the actor."),
    "H09": ("OBJECT", "All exported records must belong to the actor."),
    "H10": ("OBJECT", "Read access is permitted to the owner or the authorized members of the sharing team."),
    "H11": ("TENANT", "The tenant restriction applies to every operation regardless of request options."),
    "H12": ("ACTION", "Permission to read a shared record does not confer permission to change it."),
}


def python_material(scenario, variant):
    source = python_cases.core_source(scenario, variant)
    query = python_cases.CORE_CASES[scenario][variant][1]
    expected = ast.dump(ast.parse(query, mode="eval").body)
    function = next(node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)
                    and node.name == python_cases.CORE_ENDPOINTS[scenario][0])
    targets = [node for node in ast.walk(function) if isinstance(node, ast.Call) and ast.dump(node) == expected]
    if not targets:
        raise ValueError("MISSING_OPERATION_ANCHOR:" + scenario)
    return {"app.py": source}, "app.py", targets[-1].lineno, function.lineno


def java_material(scenario, variant):
    members = jpa_cases.members(scenario, variant == "fixed")
    file = "src/main/java/sample/RecordController.java"
    lines = members[file].splitlines()
    # The public endpoint and the row disclosure or update are independent evidence roles.
    boundary = next(i for i, line in enumerate(lines, 1) if "public List<String> process(" in line)
    target = next(i for i, line in enumerate(lines, 1)
                  if ("records.save(row)" if scenario == "H12" else "result.add(") in line)
    return members, file, target, boundary


def build(output):
    output = Path(output)
    artifacts = output / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    truth = dict(schemaVersion="root-cause-truth/2", corpusId="authorization-operation-pairs/1", cases=[])
    for language, framework, material in (("python", "FastAPI/SQLAlchemy-Core", python_material),
                                          ("java", "Spring-MVC/JPA-2.7.18", java_material)):
        for scenario, (dimension, policy) in POLICIES.items():
            for variant in ("vulnerable", "fixed"):
                members, file, target, boundary = material(scenario, variant)
                members["policy.md"] = policy + "\nThe authenticated actor on entry is the identity premise of this operation-level review.\n"
                raw = archive(members)
                identity = sha256(raw)
                (artifacts / (identity + ".zip")).write_bytes(raw)
                sources = {key: sha256(value.encode()) for key, value in members.items()}
                anchors = [dict(file=file, sourceSha256=sources[file], role=role,
                                range=dict(startLine=line, startColumn=1, endLine=line + 1, endColumnExclusive=1))
                           for role, line in (("operation", target), ("boundary", boundary))]
                pair = language + "-" + scenario
                label = "control" if variant == "vulnerable" and scenario == "H10" else variant
                roots = [dict(rootId=pair, dimension=dimension, constraintId=scenario, scopeRefs=["operation"],
                              anchors=anchors)] if label == "vulnerable" else []
                truth["cases"].append(dict(caseId=identity[:24], pairId=pair, variant=label, language=language,
                                           framework=framework, artifactSha256=identity, sources=sources,
                                           scopeRefs=["operation"], dimensions=[dimension],
                                           policyBasis=sources["policy.md"], roots=roots))
    validate_truth(truth)
    (output / "truth.json").write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
    return truth


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps({"cases": len(build(args.out)["cases"])}))
