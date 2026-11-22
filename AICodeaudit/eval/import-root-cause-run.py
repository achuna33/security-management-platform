import argparse
import json
from pathlib import Path
import zipfile

from root_cause_artifacts import ARCHIVE_LIMIT, FILE_LIMIT, ArtifactSet, read_document, require, sha256, source_path
from root_cause_eval import blind_packet, canonical_digest, digest, text, validate_runs, verified_receipt


FINGERPRINT_FIELDS = ("contractVersion", "projectId", "snapshotId", "artifactSha256", "inventoryVersion", "extractorVersion", "factsDigest", "policyDigest", "configDigest", "modelFingerprint", "modelRevision", "promptDigest", "skillDigest", "toolsetDigest", "evaluationMode", "corpusDigest", "publicationMode", "schedulingDigest")


def import_run(assessment_file, context_file, archive_file, runtime_sources, scope_refs, mode, producer, output):
    assessment = read_document(assessment_file)
    if isinstance(assessment, dict) and "assessment" in assessment:
        assessment = assessment["assessment"]
    context = read_document(context_file)
    require(isinstance(context, dict) and isinstance(assessment, dict), "PLATFORM_EXPORT_OBJECTS_REQUIRED")
    require(all(key in context for key in FINGERPRINT_FIELDS), "PLATFORM_CONTEXT_INCOMPLETE")
    require(type(context["contractVersion"]) is int and context["contractVersion"] == 2, "PLATFORM_CONTEXT_VERSION")
    for key in ("projectId", "snapshotId", "ownerId"):
        require(type(context.get(key)) is int and context[key] > 0, "PLATFORM_CONTEXT_IDENTITY")
    require(text(context.get("ownerKind")) and text(context.get("artifactRef")), "PLATFORM_CONTEXT_IDENTITY")
    require(context["publicationMode"] in {"SHADOW_V2", "ENFORCE_V2"}, "PLATFORM_PUBLICATION_MODE")
    values = {key: context[key] for key in FINGERPRINT_FIELDS}
    authorization_digest = context.get("authorizationContextDigest")
    if authorization_digest is not None:
        require(digest(authorization_digest), "PLATFORM_AUTHORIZATION_DIGEST_INVALID")
        values["authorizationContextDigest"] = authorization_digest
    fingerprint = canonical_digest(values)
    require(assessment.get("runFingerprint") == fingerprint, "PLATFORM_CONTEXT_FINGERPRINT_MISMATCH")
    require(digest(context["artifactSha256"]), "PLATFORM_ARTIFACT_DIGEST")
    archive_file = Path(archive_file)
    require(not archive_file.is_symlink(), "ARTIFACT_SYMLINK")
    with archive_file.open("rb") as stream:
        raw = stream.read(ARCHIVE_LIMIT + 1)
    require(len(raw) <= ARCHIVE_LIMIT and sha256(raw) == context["artifactSha256"], "PLATFORM_ARCHIVE_BYTES_MISMATCH")
    sources = {}
    expanded = 0
    with zipfile.ZipFile(archive_file) as archive:
        require(0 < len(archive.infolist()) <= 1000, "ARCHIVE_MEMBER_LIMIT")
        for member in archive.infolist():
            name = source_path(member.filename)
            require(name not in sources and member.file_size <= FILE_LIMIT, "ARCHIVE_DUPLICATE_OR_FILE_LIMIT")
            expanded += member.file_size
            require(expanded <= 64 * 1024 * 1024, "ARCHIVE_CUMULATIVE_EXPANSION_LIMIT")
            with archive.open(member) as stream:
                content = stream.read(FILE_LIMIT + 1)
            require(len(content) <= FILE_LIMIT, "SOURCE_FILE_LIMIT")
            sources[name] = sha256(content)
    runtime = {}
    for source in runtime_sources:
        filename = Path(source)
        require(filename.name not in runtime, "RUNTIME_SOURCE_NAME_COLLISION")
        with filename.open("rb") as stream:
            content = stream.read(FILE_LIMIT + 1)
        require(len(content) <= FILE_LIMIT, "RUNTIME_SOURCE_FILE_LIMIT")
        runtime[filename.name] = sha256(content)
    require(runtime, "RUNTIME_SOURCES_REQUIRED")
    configuration = {key: context[key] for key in ("modelFingerprint", "promptDigest", "skillDigest", "toolsetDigest", "policyDigest")}
    configuration.update(runtimeDigest=canonical_digest(runtime), budgetDigest=context["configDigest"])
    case = {"caseId": context["artifactSha256"][:24], "artifactSha256": context["artifactSha256"], "runFingerprint": fingerprint,
            "scopeBindings": {assessment.get("scope"): scope_refs}, "assessments": [assessment]}
    runs = {"schemaVersion": "root-cause-runs/2", "evaluationMode": mode, "producerId": producer, "configuration": configuration, "cases": [case]}
    validate_runs(runs)
    output = Path(output)
    artifacts_directory = output / "artifacts"
    artifacts_directory.mkdir(parents=True, exist_ok=True)
    artifact_destination = artifacts_directory / (context["artifactSha256"] + ".zip")
    require(not artifact_destination.is_symlink(), "ARTIFACT_SYMLINK")
    artifact_destination.write_bytes(raw)
    artifacts = ArtifactSet(artifacts_directory)
    manifest = {"artifactSha256": context["artifactSha256"], "sources": sources}
    artifacts.verify(manifest)
    verified = sum(verified_receipt(assessment, receipt, manifest, artifacts) is not None for receipt in assessment["receipts"])
    report = {"schemaVersion": "root-cause-platform-import/1", "contextEvaluationMode": context["evaluationMode"], "declaredEvaluationMode": mode,
              "assessmentSha256": canonical_digest(assessment), "contextSha256": canonical_digest(context), "runtimeSources": runtime,
              "runtimeAttestation": "SUPPLIED_SOURCE_DIGESTS_NOT_BINARY_OR_EXECUTION_PROOF", "validReceipts": verified, "unverifiedReceipts": len(assessment["receipts"]) - verified,
              "manifest": manifest, "runsSha256": canonical_digest(runs)}
    for name, document in (("runs.json", runs), ("blind-packet.json", blind_packet(runs)), ("import-manifest.json", report)):
        (output / name).write_text(json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description="从实际v2 assessment和冻结上下文离线装配评测运行，不提供真值或自动裁决")
    for option in ("assessment", "context", "artifact", "producer", "out"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--runtime-source", action="append", required=True)
    parser.add_argument("--scope-ref", action="append", required=True)
    parser.add_argument("--mode", choices=("live", "replay", "mock"), required=True)
    arguments = parser.parse_args()
    try:
        report = import_run(arguments.assessment, arguments.context, arguments.artifact, arguments.runtime_source, arguments.scope_ref, arguments.mode, arguments.producer, arguments.out)
        print(json.dumps({key: report[key] for key in ("validReceipts", "unverifiedReceipts", "contextEvaluationMode", "declaredEvaluationMode")}))
    except (OSError, ValueError, KeyError, TypeError, RecursionError, zipfile.BadZipFile) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
