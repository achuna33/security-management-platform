import hashlib
import json
import re

from root_cause_artifacts import ArtifactSet, sha256, source_path


VERSION = "root-cause-score/2"
DIMENSIONS = {"IDENTITY", "ACTION", "OBJECT", "TENANT", "FIELD", "STATE"}
STATES = {"PENDING", "RUNNING", "COMPLETED", "FAILED", "CANCELLED", "BLOCKED"}
LIMIT = 1000


def canonical_digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def fields(value, required, optional=()):
    require(isinstance(value, dict), "EXPECTED_OBJECT")
    require(set(required) <= set(value) <= set(required) | set(optional), "MISSING_OR_UNKNOWN_FIELDS")


def text(value):
    return isinstance(value, str) and 0 < len(value) <= 2048 and value == value.strip() and not any(ord(character) < 32 for character in value)


def digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def rows(value, maximum=LIMIT):
    require(isinstance(value, list) and len(value) <= maximum, "ARRAY_LIMIT_OR_TYPE")
    return value


def strings(value):
    rows(value)
    require(all(text(item) for item in value) and len(set(value)) == len(value), "INVALID_OR_DUPLICATE_STRINGS")
    return value


def path(value):
    return source_path(value)


def source_range(value):
    fields(value, ("startLine", "startColumn", "endLine", "endColumnExclusive"))
    require(all(type(item) is int and item > 0 for item in value.values()), "INVALID_SOURCE_COORDINATES")
    start = value["startLine"], value["startColumn"]
    end = value["endLine"], value["endColumnExclusive"]
    require(start < end, "EMPTY_OR_REVERSED_SOURCE_RANGE")
    return start, end


def anchor(value, sources):
    fields(value, ("file", "sourceSha256", "range", "role"))
    path(value["file"])
    require(text(value["role"]), "ANCHOR_ROLE_REQUIRED")
    require(digest(value["sourceSha256"]) and sources.get(value["file"]) == value["sourceSha256"], "SOURCE_MANIFEST_MISMATCH")
    source_range(value["range"])


def contains(outer, inner):
    outer_start, outer_end = source_range(outer)
    inner_start, inner_end = source_range(inner)
    return outer_start <= inner_start and inner_end <= outer_end


def validate_truth(truth):
    fields(truth, ("schemaVersion", "corpusId", "cases"))
    require(truth["schemaVersion"] == "root-cause-truth/2" and text(truth["corpusId"]), "TRUTH_VERSION_OR_ID")
    require(rows(truth["cases"]), "EMPTY_CORPUS")
    identities = set()
    pairs = {}
    for case in rows(truth["cases"]):
        fields(case, ("caseId", "pairId", "variant", "language", "framework", "artifactSha256", "sources", "scopeRefs", "dimensions", "policyBasis", "roots"))
        require(all(text(case[key]) for key in ("caseId", "pairId", "language", "framework", "policyBasis")), "CASE_IDENTITY")
        require(case["caseId"] not in identities and isinstance(case["variant"], str) and case["variant"] in {"vulnerable", "control", "fixed"}, "CASE_DUPLICATE_OR_VARIANT")
        identities.add(case["caseId"])
        require(digest(case["artifactSha256"]), "ARTIFACT_DIGEST")
        require(isinstance(case["sources"], dict) and 0 < len(case["sources"]) <= LIMIT, "SOURCE_MANIFEST")
        for filename, source_digest in case["sources"].items():
            path(filename)
            require(digest(source_digest), "SOURCE_DIGEST")
        require(strings(case["scopeRefs"]) and strings(case["dimensions"]) and set(case["dimensions"]) <= DIMENSIONS, "CASE_SCOPE_OR_DIMENSION")
        roots = rows(case["roots"], 100)
        require(bool(roots) == (case["variant"] == "vulnerable"), "ROOTS_VARIANT_MISMATCH")
        root_ids = set()
        signatures = set()
        for root in roots:
            fields(root, ("rootId", "dimension", "constraintId", "scopeRefs", "anchors"))
            require(text(root["rootId"]) and root["rootId"] not in root_ids, "ROOT_ID_DUPLICATE")
            root_ids.add(root["rootId"])
            require(text(root["dimension"]) and root["dimension"] in case["dimensions"] and text(root["constraintId"]), "ROOT_DIMENSION_OR_CONSTRAINT")
            require(strings(root["scopeRefs"]) and set(root["scopeRefs"]) <= set(case["scopeRefs"]), "ROOT_SCOPE")
            require(rows(root["anchors"], 32), "ROOT_ANCHORS_EMPTY")
            for location in root["anchors"]:
                anchor(location, case["sources"])
            signature = canonical_digest([root["dimension"], root["constraintId"], sorted(root["scopeRefs"]), sorted(root["anchors"], key=canonical_digest)])
            require(signature not in signatures, "DUPLICATE_ROOT_SEMANTICS")
            signatures.add(signature)
        pair = pairs.setdefault(case["pairId"], {})
        require(case["variant"] not in pair, "DUPLICATE_PAIR_VARIANT")
        pair[case["variant"]] = case
    for pair in pairs.values():
        require(set(pair) in ({"vulnerable", "fixed"}, {"control", "fixed"}), "INCOMPLETE_PAIR")
        before, after = pair.get("vulnerable", pair.get("control")), pair["fixed"]
        require(all(before[key] == after[key] for key in ("language", "framework", "scopeRefs", "dimensions", "policyBasis")), "PAIR_CONTRACT_MISMATCH")
        require(before["artifactSha256"] != after["artifactSha256"], "PAIR_IDENTICAL_ARTIFACTS")
    return {case["caseId"]: case for case in truth["cases"]}


def validate_runs(runs):
    fields(runs, ("schemaVersion", "evaluationMode", "producerId", "configuration", "cases"))
    require(runs["schemaVersion"] == "root-cause-runs/2" and isinstance(runs["evaluationMode"], str) and runs["evaluationMode"] in {"live", "replay", "mock"}, "RUN_VERSION_OR_MODE")
    require(text(runs["producerId"]), "PRODUCER_ID")
    fields(runs["configuration"], ("modelFingerprint", "promptDigest", "skillDigest", "toolsetDigest", "runtimeDigest", "policyDigest", "budgetDigest"))
    require(all(digest(value) for value in runs["configuration"].values()), "CONFIGURATION_DIGESTS")
    identities = set()
    total_assessments = 0
    total_findings = 0
    for case in rows(runs["cases"]):
        fields(case, ("caseId", "artifactSha256", "runFingerprint", "scopeBindings", "assessments"))
        require(text(case["caseId"]) and case["caseId"] not in identities, "RUN_CASE_DUPLICATE")
        identities.add(case["caseId"])
        require(digest(case["artifactSha256"]) and digest(case["runFingerprint"]), "RUN_BINDING_DIGEST")
        require(isinstance(case["scopeBindings"], dict) and len(case["scopeBindings"]) <= LIMIT, "SCOPE_BINDINGS_LIMIT")
        for key, scopes in case["scopeBindings"].items():
            require(text(key) and strings(scopes), "SCOPE_BINDING")
        assessment_scopes = set()
        for assessment in rows(case["assessments"]):
            require(all(value != "0" * 64 for value in runs["configuration"].values()), "PLACEHOLDER_CONFIGURATION_NOT_EXECUTION")
            total_assessments += 1
            require(isinstance(assessment, dict) and type(assessment.get("contractVersion")) is int and assessment["contractVersion"] == 2, "ASSESSMENT_V2_REQUIRED")
            require(assessment.get("runFingerprint") == case["runFingerprint"], "ASSESSMENT_FINGERPRINT_MISMATCH")
            scope = assessment.get("scope")
            require(text(scope) and scope in case["scopeBindings"] and scope not in assessment_scopes, "ASSESSMENT_SCOPE_BINDING_OR_DUPLICATE")
            assessment_scopes.add(scope)
            require(text(assessment.get("executionState")) and assessment["executionState"] in STATES and text(assessment.get("semanticCoverage")) and assessment["semanticCoverage"] in {"OPEN", "CLOSED"}, "ASSESSMENT_STATES")
            for key in ("findings", "claims", "debts", "receipts"):
                rows(assessment.get(key))
            strings(assessment["receipts"])
            require(isinstance(assessment.get("evidenceMetadata"), dict) and len(assessment["evidenceMetadata"]) <= LIMIT, "EVIDENCE_METADATA_LIMIT")
            require(all(isinstance(item, dict) and text(item.get("findingKey")) for item in assessment["findings"]), "FINDING_KEY_REQUIRED")
            claim_ids = set()
            for claim in assessment["claims"]:
                require(isinstance(claim, dict) and text(claim.get("claimId")) and claim["claimId"] not in claim_ids, "CLAIM_ID_OR_DUPLICATE")
                claim_ids.add(claim["claimId"])
                require(text(claim.get("dimension")) and claim["dimension"] in DIMENSIONS and text(claim.get("result")) and claim["result"] in {"SATISFIED", "VIOLATED", "UNKNOWN", "NOT_APPLICABLE"}, "CLAIM_DIMENSION_OR_RESULT")
                strings(claim.get("evidenceRefs"))
            for finding in assessment["findings"]:
                for key in ("affectedScopes", "violatedClaims", "evidenceRefs"):
                    strings(finding.get(key))
                for key in ("operationAnchor", "boundaryAnchor"):
                    require(finding.get(key) is None or text(finding[key]), "FINDING_ANCHOR_TYPE")
            for key in ("tokensIn", "tokensOut", "llmCalls", "toolCalls", "durationMs"):
                if key in assessment:
                    require(type(assessment[key]) is int and 0 <= assessment[key] <= 10 ** 15, "INVALID_EXECUTION_COST")
            total_findings += len(assessment["findings"])
            require(total_assessments <= 10000 and total_findings <= 10000, "RUN_CUMULATIVE_LIMIT")
    return {case["caseId"]: case for case in runs["cases"]}


def predictions(case):
    values = {}
    for assessment in case["assessments"]:
        for finding in assessment["findings"]:
            identity = finding["findingKey"]
            if identity in values:
                require(canonical_digest(values[identity][0]) == canonical_digest(finding), "FINDING_KEY_CONFLICT")
                values[identity][1].append(assessment)
            else:
                values[identity] = (finding, [assessment])
    return values


def blind_packet(runs):
    validate_runs(runs)
    packet = {"schemaVersion": "root-cause-blind-packet/2", "evaluationMode": runs["evaluationMode"], "runsSha256": canonical_digest(runs), "configuration": runs["configuration"], "cases": []}
    for case in sorted(runs["cases"], key=lambda value: value["caseId"]):
        findings = []
        for finding_key, (finding, assessments) in sorted(predictions(case).items()):
            metadata = {}
            for assessment in assessments:
                for receipt in finding.get("evidenceRefs", []):
                    if receipt in assessment["evidenceMetadata"]:
                        metadata[receipt] = public_metadata(assessment["evidenceMetadata"][receipt])
            findings.append({"findingKey": finding_key, "findingDigest": canonical_digest(finding),
                             "affectedScopes": finding.get("affectedScopes", []), "operationAnchor": finding.get("operationAnchor"),
                             "boundaryAnchor": finding.get("boundaryAnchor"), "evidenceMetadata": metadata})
        sources = {}
        for assessment in case["assessments"]:
            for receipt in assessment["receipts"]:
                if receipt in assessment["evidenceMetadata"]:
                    sources[receipt] = public_metadata(assessment["evidenceMetadata"][receipt])
        packet["cases"].append({"caseId": case["caseId"], "artifactSha256": case["artifactSha256"], "runFingerprint": case["runFingerprint"],
                                "scopeBindings": case["scopeBindings"], "findings": findings, "evidenceMetadata": sources})
    return packet


def public_metadata(metadata):
    if not isinstance(metadata, dict):
        return None
    allowed = {"file", "sourceSha256", "evidenceId", "deliveryReceiptId", "deliveredSha256", "resolution", "deliveredRange"}
    result = {key: value for key, value in metadata.items() if key in allowed and key != "deliveredRange" and (value is None or text(value))}
    interval = metadata.get("deliveredRange")
    if isinstance(interval, dict):
        result["deliveredRange"] = {key: interval.get(key) if type(interval.get(key)) is int else None for key in ("startLine", "startColumn", "endLine", "endColumnExclusive")}
    return result


def validate_reviews(reviews, runs, run_cases):
    fields(reviews, ("schemaVersion", "reviewerId", "independent", "blindPacketSha256", "judgments", "caseJudgments"))
    require(reviews["schemaVersion"] == "root-cause-adjudications/2" and reviews["independent"] is True, "INDEPENDENT_REVIEW_REQUIRED")
    require(text(reviews["reviewerId"]) and reviews["reviewerId"] != runs["producerId"], "REVIEWER_NOT_INDEPENDENT")
    require(reviews["blindPacketSha256"] == canonical_digest(blind_packet(runs)), "BLIND_PACKET_BINDING_MISMATCH")
    result = {}
    by_case = {identity: predictions(case) for identity, case in run_cases.items()}
    for judgment in rows(reviews["judgments"], 10000):
        fields(judgment, ("caseId", "findingKey", "findingDigest", "runFingerprint", "artifactSha256", "decision", "basisRef"), ("semantic",))
        require(text(judgment["caseId"]) and judgment["caseId"] in run_cases, "REVIEW_CASE_UNKNOWN")
        case = run_cases[judgment["caseId"]]
        require(text(judgment["findingKey"]), "REVIEW_FINDING_KEY")
        finding = by_case[judgment["caseId"]].get(judgment["findingKey"])
        require(finding is not None and judgment["findingDigest"] == canonical_digest(finding[0]), "REVIEW_FINDING_BINDING_MISMATCH")
        require(judgment["artifactSha256"] == case["artifactSha256"] and judgment["runFingerprint"] == case["runFingerprint"], "REVIEW_RUN_BINDING_MISMATCH")
        require(text(judgment["decision"]) and judgment["decision"] in {"CONFIRMED", "REJECTED", "UNRESOLVED"} and text(judgment["basisRef"]), "REVIEW_DECISION_OR_BASIS")
        identity = judgment["caseId"], judgment["findingKey"]
        require(identity not in result, "DUPLICATE_REVIEW")
        if judgment["decision"] == "CONFIRMED":
            semantic = judgment.get("semantic")
            fields(semantic, ("dimension", "constraintId", "scopeRefs", "anchors"))
            require(text(semantic["dimension"]) and semantic["dimension"] in DIMENSIONS and text(semantic["constraintId"]), "REVIEW_SEMANTIC_CLASSIFICATION")
            require(strings(semantic["scopeRefs"]) and rows(semantic["anchors"], 32), "REVIEW_SCOPE_OR_ANCHORS")
            validate_review_anchors(semantic["anchors"])
        else:
            require("semantic" not in judgment, "NONCONFIRMED_SEMANTICS")
        result[identity] = judgment
    negative = {}
    for judgment in rows(reviews["caseJudgments"]):
        fields(judgment, ("caseId", "runFingerprint", "artifactSha256", "decision", "basisRef", "coverage"))
        require(text(judgment["caseId"]) and judgment["caseId"] in run_cases and judgment["caseId"] not in negative, "CASE_REVIEW_UNKNOWN_OR_DUPLICATE")
        case = run_cases[judgment["caseId"]]
        require(judgment["runFingerprint"] == case["runFingerprint"] and judgment["artifactSha256"] == case["artifactSha256"], "CASE_REVIEW_BINDING_MISMATCH")
        require(text(judgment["decision"]) and judgment["decision"] in {"SAFE", "UNRESOLVED"} and text(judgment["basisRef"]), "CASE_REVIEW_DECISION_OR_BASIS")
        seen = set()
        for item in rows(judgment["coverage"]):
            fields(item, ("scopeRef", "dimension", "anchors", "basisRef"))
            require(text(item["scopeRef"]) and text(item["dimension"]) and item["dimension"] in DIMENSIONS and text(item["basisRef"]), "CASE_REVIEW_COVERAGE")
            key = item["scopeRef"], item["dimension"]
            require(key not in seen, "CASE_REVIEW_DUPLICATE_COVERAGE")
            seen.add(key)
            require(rows(item["anchors"], 32), "CASE_REVIEW_ANCHORS_EMPTY")
            validate_review_anchors(item["anchors"])
        negative[judgment["caseId"]] = judgment
    return result, negative


def validate_review_anchors(anchors):
    for location in anchors:
        require(isinstance(location, dict), "REVIEW_ANCHOR_TYPE")
        anchor(location, {location.get("file"): location.get("sourceSha256")} if text(location.get("file")) else {})


def verified_receipt(assessment, receipt, truth, artifacts):
    identity = id(assessment), receipt, truth["artifactSha256"]
    if identity in artifacts.receipt_checks:
        return artifacts.receipt_checks[identity]
    require(len(artifacts.receipt_checks) < 20000, "RECEIPT_CHECK_LIMIT")
    try:
        require(receipt in assessment["receipts"], "RECEIPT_NOT_DELIVERED")
        metadata = assessment["evidenceMetadata"].get(receipt)
        require(isinstance(metadata, dict) and metadata.get("resolution") == "FOUND", "SOURCE_NOT_FOUND")
        require(metadata.get("deliveryReceiptId") == receipt and digest(metadata.get("evidenceId")), "RECEIPT_IDENTITY")
        filename = metadata.get("file")
        require(text(filename) and truth["sources"].get(filename) == metadata.get("sourceSha256"), "RECEIPT_SOURCE_MISMATCH")
        source_range(metadata.get("deliveredRange"))
        fragment = artifacts.fragment(truth["artifactSha256"], filename, metadata["deliveredRange"])
        encoded = fragment.encode("utf-8")
        artifacts.delivery_bytes += len(encoded)
        require(artifacts.delivery_bytes <= 64 * 1024 * 1024, "DELIVERY_CUMULATIVE_BYTE_LIMIT")
        delivered_digest = sha256(encoded)
        require(delivered_digest == metadata.get("deliveredSha256"), "DELIVERY_BYTES_MISMATCH")
        require(sha256((metadata["evidenceId"] + "|" + delivered_digest).encode("utf-8")) == receipt, "DELIVERY_RECEIPT_MISMATCH")
        if metadata.get("content") is not None:
            require(metadata["content"] == fragment, "DELIVERY_CONTENT_MISMATCH")
        artifacts.receipt_checks[identity] = metadata
        return metadata
    except (ValueError, TypeError, KeyError):
        artifacts.receipt_checks[identity] = None
        return None


def anchors_delivered(assessment, refs, locations, truth, artifacts):
    covered = set()
    for receipt in refs:
        metadata = verified_receipt(assessment, receipt, truth, artifacts)
        if metadata is None:
            continue
        for index, location in enumerate(locations):
            if metadata["file"] == location["file"] and metadata["sourceSha256"] == location["sourceSha256"] and contains(metadata["deliveredRange"], location["range"]):
                covered.add(index)
    return len(covered) == len(locations)


def evidence_valid(case, prediction, semantic, truth, artifacts):
    finding, assessments = prediction
    try:
        for location in semantic["anchors"]:
            anchor(location, truth["sources"])
            artifacts.fragment(truth["artifactSha256"], location["file"], location["range"])
        scopes = set()
        for ref in strings(finding.get("affectedScopes")):
            require(ref in case["scopeBindings"], "FINDING_SCOPE_UNBOUND")
            scopes.update(case["scopeBindings"][ref])
        require(set(semantic["scopeRefs"]) == scopes and scopes <= set(truth["scopeRefs"]), "FINDING_SCOPE_MISMATCH")
        refs = strings(finding.get("evidenceRefs"))
        require(refs, "NO_FINDING_EVIDENCE")
        for assessment in assessments:
            if assessment["executionState"] != "COMPLETED":
                continue
            claims = {claim.get("claimId"): claim for claim in assessment["claims"] if isinstance(claim, dict)}
            for claim_id in finding["violatedClaims"]:
                claim = claims.get(claim_id, {})
                if claim.get("dimension") != semantic["dimension"] or claim.get("result") != "VIOLATED":
                    continue
                if claim.get("applicableScope") not in {None, assessment["scope"]}:
                    continue
                common_refs = sorted(set(refs) & set(claim["evidenceRefs"]))
                if anchors_delivered(assessment, common_refs, semantic["anchors"], truth, artifacts):
                    return True
        return False
    except (ValueError, TypeError, KeyError, AttributeError):
        return False


def root_matches(root, semantic):
    if root["dimension"] != semantic["dimension"] or root["constraintId"] != semantic["constraintId"] or set(root["scopeRefs"]) != set(semantic["scopeRefs"]):
        return False
    return all(any(expected["role"] == actual["role"] and expected["file"] == actual["file"] and expected["sourceSha256"] == actual["sourceSha256"] and contains(expected["range"], actual["range"])
                   for actual in semantic["anchors"]) for expected in root["anchors"])


def maximum_matching(edges):
    matched = {}
    for prediction in sorted(edges):
        queue = [prediction]
        parents = {prediction: None}
        root_parent = {}
        free_root = None
        for current in queue:
            for root_id in sorted(edges[current]):
                if root_id in root_parent:
                    continue
                root_parent[root_id] = current
                if root_id not in matched:
                    free_root = root_id
                    break
                previous = matched[root_id]
                if previous not in parents:
                    parents[previous] = root_id
                    queue.append(previous)
            if free_root is not None:
                break
        while free_root is not None:
            current = root_parent[free_root]
            previous_root = parents[current]
            matched[free_root] = current
            free_root = previous_root
    return matched


def safe_closed(case, truth, judgment, artifacts):
    if case is None or judgment is None or judgment["decision"] != "SAFE" or not case["assessments"]:
        return False
    expected = {(scope, dimension) for scope in truth["scopeRefs"] for dimension in truth["dimensions"]}
    coverage = {(item["scopeRef"], item["dimension"]): item for item in judgment["coverage"]}
    if set(coverage) != expected or set(case["scopeBindings"]) != {assessment["scope"] for assessment in case["assessments"]}:
        return False
    try:
        for item in coverage.values():
            for location in item["anchors"]:
                anchor(location, truth["sources"])
                artifacts.fragment(truth["artifactSha256"], location["file"], location["range"])
    except (ValueError, TypeError, KeyError):
        return False
    closed = set()
    observations = []
    for primary in case["assessments"]:
        observations.append(primary)
        review = primary.get("review")
        if review is None:
            continue
        if not isinstance(review, dict) or type(review.get("selected")) is not bool:
            return False
        if review["selected"]:
            independent = review.get("independentAssessment")
            if review.get("state") != "AGREED" or not isinstance(independent, dict):
                return False
            if type(independent.get("contractVersion")) is not int or independent["contractVersion"] != 2 or any(primary.get(key) != independent.get(key) for key in ("scope", "runFingerprint", "planUnitId", "attemptNo")):
                return False
            observations.append(independent)
        elif review.get("state") is not None and review["state"] != "NOT_SELECTED":
            return False
    for assessment in observations:
        if not all(isinstance(assessment.get(key), list) for key in ("claims", "debts", "receipts", "findings")) or not isinstance(assessment.get("evidenceMetadata"), dict):
            return False
        if any(not isinstance(claim, dict) or not text(claim.get("claimId")) or not text(claim.get("dimension")) or not text(claim.get("result")) or not isinstance(claim.get("evidenceRefs"), list) or not all(text(ref) for ref in claim["evidenceRefs"]) for claim in assessment["claims"]):
            return False
        if len({claim["claimId"] for claim in assessment["claims"]}) != len(assessment["claims"]):
            return False
        if assessment.get("executionState") != "COMPLETED" or assessment.get("semanticCoverage") != "CLOSED" or assessment["debts"]:
            return False
        if assessment["findings"]:
            return False
        for scope in case["scopeBindings"][assessment["scope"]]:
            if scope not in truth["scopeRefs"]:
                return False
            for dimension in truth["dimensions"]:
                claims = [claim for claim in assessment["claims"] if claim.get("dimension") == dimension]
                if not claims or any(claim["result"] not in {"SATISFIED", "NOT_APPLICABLE"} for claim in claims):
                    return False
                obligation = coverage[scope, dimension]
                for claim in claims:
                    if claim.get("applicableScope") is not None and claim["applicableScope"] != assessment["scope"]:
                        return False
                    if claim["result"] == "NOT_APPLICABLE" and not text(claim.get("reason")):
                        return False
                    if not anchors_delivered(assessment, claim["evidenceRefs"], obligation["anchors"], truth, artifacts):
                        return False
                closed.add((scope, dimension))
    return closed == expected


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def summarize(cases):
    counts = {key: sum(case[key] for case in cases) for key in ("tp", "fp", "fn", "duplicates", "uFindings", "uOracle", "predictions", "safeCases", "safeAlertCases", "fpCases", "tnCases", "uSafe", "positiveCases", "detectedCases")}
    counts.update(conditionalPrecision=ratio(counts["tp"], counts["tp"] + counts["fp"] + counts["duplicates"]), recall=ratio(counts["tp"], counts["tp"] + counts["fn"]),
                  allAlertYield=ratio(counts["tp"], counts["predictions"]),
                  adjudicationRate=ratio(counts["tp"] + counts["fp"] + counts["duplicates"], counts["predictions"]),
                  safeFprAdjudicated=ratio(counts["fpCases"], counts["fpCases"] + counts["tnCases"]),
                  safeAlertRate=ratio(counts["safeAlertCases"], counts["safeCases"]), safeAdjudicationRate=ratio(counts["fpCases"] + counts["tnCases"], counts["safeCases"]),
                  caseRecall=ratio(counts["detectedCases"], counts["positiveCases"]))
    return counts


def score(truth, runs, reviews=None, artifact_directory=None):
    require(artifact_directory is not None, "ARTIFACT_DIRECTORY_REQUIRED")
    truth_cases = validate_truth(truth)
    run_cases = validate_runs(runs)
    artifacts = ArtifactSet(artifact_directory)
    for case in truth_cases.values():
        artifacts.verify(case)
        for root in case["roots"]:
            for location in root["anchors"]:
                artifacts.fragment(case["artifactSha256"], location["file"], location["range"])
    require(set(run_cases) <= set(truth_cases), "FOREIGN_RUN_CASE")
    for identity, case in run_cases.items():
        require(case["artifactSha256"] == truth_cases[identity]["artifactSha256"], "RUN_ARTIFACT_MISMATCH")
        require(all(set(scopes) <= set(truth_cases[identity]["scopeRefs"]) for scopes in case["scopeBindings"].values()), "RUN_SCOPE_OUTSIDE_TRUTH")
    judgments, negative = validate_reviews(reviews, runs, run_cases) if reviews is not None else ({}, {})
    results = []
    match_work = 0
    operation_scopes = {}
    for identity, truth_case in sorted(truth_cases.items()):
        case = run_cases.get(identity)
        found = predictions(case) if case else {}
        decisions = {}
        edges = {}
        for finding_key, prediction in sorted(found.items()):
            judgment = judgments.get((identity, finding_key))
            decision = "UNRESOLVED" if judgment is None else judgment["decision"]
            if decision == "CONFIRMED" and not evidence_valid(case, prediction, judgment["semantic"], truth_case, artifacts):
                decision = "SOURCE_OR_CLAIM_UNVERIFIED"
            decisions[finding_key] = decision
            if decision == "CONFIRMED":
                match_work += sum(len(root["anchors"]) * len(judgment["semantic"]["anchors"]) for root in truth_case["roots"])
                require(match_work <= 2000000, "ROOT_MATCH_WORK_LIMIT")
                edges[finding_key] = [root["rootId"] for root in truth_case["roots"] if root_matches(root, judgment["semantic"])]
        matched = maximum_matching(edges)
        matched_findings = set(matched.values())
        for finding_key in edges:
            if finding_key not in matched_findings:
                decisions[finding_key] = "DUPLICATE" if edges[finding_key] else "ORACLE_CONFLICT"
        false_positives = sum(decision == "REJECTED" for decision in decisions.values())
        duplicates = sum(decision == "DUPLICATE" for decision in decisions.values())
        oracle_conflicts = sum(decision == "ORACLE_CONFLICT" for decision in decisions.values())
        safe = not truth_case["roots"]
        unknown = sum(decision in {"UNRESOLVED", "SOURCE_OR_CLAIM_UNVERIFIED"} for decision in decisions.values())
        true_negative = safe and not found and safe_closed(case, truth_case, negative.get(identity), artifacts)
        states = {item["executionState"] for item in case["assessments"]} if case else set()
        if not states or states == {"PENDING"}:
            outcome = "NOT_EXECUTED"
        elif safe and false_positives:
            outcome = "FP"
        elif true_negative:
            outcome = "SAFE"
        elif not safe and len(matched) == len(truth_case["roots"]):
            outcome = "HIT"
        elif states.intersection({"FAILED", "CANCELLED", "BLOCKED"}):
            outcome = "FAILED"
        elif safe or unknown or oracle_conflicts or any(a["semanticCoverage"] == "OPEN" for a in case["assessments"]):
            outcome = "UNRESOLVED"
        else:
            outcome = "MISS"
        if truth["corpusId"].startswith("authorization-operation-pairs/"):
            bindings = case["scopeBindings"] if case else {}
            operations = {key for key in bindings if key.startswith("authz:")}
            exported = [a for a in case["assessments"] if a["scope"] in operations] if case else []
            mapped_refs = {ref for key in operations for ref in bindings[key]}
            operation_scopes[identity] = {
                "expectedRefs": truth_case["scopeRefs"], "observedRefs": sorted(mapped_refs),
                "missingRefs": sorted(set(truth_case["scopeRefs"]) - mapped_refs),
                "exportedOperationScopes": len(operations),
                "completedOperationScopes": sum(a["executionState"] == "COMPLETED" for a in exported),
                "openSiblingScopes": [a["scope"] for a in case["assessments"] if a["scope"] not in operations
                                      and a["semanticCoverage"] == "OPEN"] if case else [],
                "projectCoverage": "UNKNOWN_OUTSIDE_EXPORT"}
        results.append({"outcome": outcome, "caseId": identity, "pairId": truth_case["pairId"], "variant": truth_case["variant"], "language": truth_case["language"], "framework": truth_case["framework"],
                        "tp": len(matched), "fp": false_positives, "fn": len(truth_case["roots"]) - len(matched), "duplicates": duplicates, "uFindings": unknown, "uOracle": oracle_conflicts, "predictions": len(found),
                        "safeCases": int(safe), "safeAlertCases": int(safe and bool(found)), "fpCases": int(safe and false_positives > 0), "tnCases": int(true_negative), "uSafe": int(safe and false_positives == 0 and not true_negative),
                        "positiveCases": int(not safe), "detectedCases": int(not safe and bool(matched)), "disposition": "NOT_EXECUTED" if case is None or not case["assessments"] else "EXPORTED",
                        "matches": [{"rootId": root_id, "findingKey": finding_key} for root_id, finding_key in sorted(matched.items())], "decisions": decisions,
                        "unmatchedRoots": sorted(root["rootId"] for root in truth_case["roots"] if root["rootId"] not in matched),
                        "rootDetails": [{"rootId": root["rootId"], "dimension": root["dimension"], "constraintId": root["constraintId"], "matched": root["rootId"] in matched} for root in truth_case["roots"]],
                        "predictionDetails": [{"findingKey": key, "decision": decision, "dimension": judgments.get((identity, key), {}).get("semantic", {}).get("dimension", "UNCLASSIFIED"), "constraintId": judgments.get((identity, key), {}).get("semantic", {}).get("constraintId", "UNCLASSIFIED")} for key, decision in sorted(decisions.items())]})
    strata = {}
    for field in ("language", "framework", "variant"):
        strata[field] = {value: summarize([case for case in results if case[field] == value]) for value in sorted({case[field] for case in results})}
    for field in ("dimension", "constraintId"):
        strata[field] = semantic_strata(results, field)
    pair_results = []
    for pair_id in sorted({case["pairId"] for case in results}):
        pair = {case["variant"]: case for case in results if case["pairId"] == pair_id}
        first = pair.get("vulnerable", pair.get("control"))
        first_passed = first["outcome"] == ("HIT" if first["positiveCases"] else "SAFE")
        status = "NOT_ESTABLISHED"
        if pair["fixed"]["fpCases"]:
            status = "FIXED_VARIANT_FALSE_ALERT"
        elif first_passed and pair["fixed"]["tnCases"]:
            status = "PAIR_PASSED"
        pair_results.append({"pairId": pair_id, "status": status})
    return {"schemaVersion": VERSION, "evaluationMode": runs["evaluationMode"], "configuration": runs["configuration"],
            "bindings": {"truthSha256": canonical_digest(truth), "runsSha256": canonical_digest(runs), "reviewsSha256": canonical_digest(reviews) if reviews is not None else None},
            "reviewAttestation": "EXTERNALLY_SUPPLIED_NOT_AUTOMATIC_SEMANTIC_ORACLE", "executionAttestation": "DECLARED_EXPORT_MODE_NOT_EXECUTION_PROOF", "artifactVerification": "RAW_ZIP_SOURCE_BYTES_AND_UTF16_RANGES",
            "authorizationOperationScopes": operation_scopes, "overall": summarize(results), "pairSuccessRate": ratio(sum(pair["status"] == "PAIR_PASSED" for pair in pair_results), len(pair_results)),
            "costs": execution_costs(run_cases), "strata": strata, "pairs": pair_results, "cases": results}


def semantic_strata(cases, field):
    values = {root[field] for case in cases for root in case["rootDetails"]} | {prediction[field] for case in cases for prediction in case["predictionDetails"]}
    result = {}
    for value in sorted(values):
        roots = [root for case in cases for root in case["rootDetails"] if root[field] == value]
        predictions_for_value = [prediction for case in cases for prediction in case["predictionDetails"] if prediction[field] == value]
        true_positives = sum(root["matched"] for root in roots)
        false_positives = sum(prediction["decision"] == "REJECTED" for prediction in predictions_for_value)
        duplicates = sum(prediction["decision"] == "DUPLICATE" for prediction in predictions_for_value)
        result[value] = {"tp": true_positives, "fn": len(roots) - true_positives, "fp": false_positives, "duplicates": duplicates,
                         "uFindings": sum(prediction["decision"] in {"UNRESOLVED", "SOURCE_OR_CLAIM_UNVERIFIED"} for prediction in predictions_for_value),
                         "uOracle": sum(prediction["decision"] == "ORACLE_CONFLICT" for prediction in predictions_for_value), "predictions": len(predictions_for_value),
                         "recall": ratio(true_positives, len(roots)), "conditionalPrecision": ratio(true_positives, true_positives + false_positives + duplicates)}
    return result


def execution_costs(cases):
    assessments = [assessment for case in cases.values() for assessment in case["assessments"]]
    result = {"provenance": "EXPORTED_PRIMARY_COUNTERS_NOT_BILLING_OR_END_TO_END_LATENCY", "assessments": len(assessments), "counters": {}}
    for key in ("tokensIn", "tokensOut", "llmCalls", "toolCalls", "durationMs"):
        known = [assessment[key] for assessment in assessments if key in assessment]
        result["counters"][key] = {"observedSum": sum(known) if known else None, "knownAssessments": len(known), "unknownAssessments": len(assessments) - len(known)}
    durations = sorted(assessment["durationMs"] for assessment in assessments if "durationMs" in assessment)
    result["primaryDurationPercentilesMs"] = {name: durations[max(0, (len(durations) * percentile + 99) // 100 - 1)] if durations else None for name, percentile in (("p50", 50), ("p95", 95))}
    result["sourceReadBytes"] = None
    result["sourceReadBytesReason"] = "NOT_EXPORTED_IN_PRIMARY_V2_DTO"
    return result
