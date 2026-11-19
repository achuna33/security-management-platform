package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditClaimSourceRequirementsTest {
    @TempDir Path directory;

    @Test
    void sixLanguageBoundaryContractsBindDistinctSubjectsAndAllFlowMembers() throws Exception {
        for (String language : Arrays.asList("java", "go", "ts", "py", "php", "cs")) {
            String first = method(language, "read"); String second = method(language, "write");
            String source = "py".equals(language) || "ts".equals(language) ? first + "\n" + second
                    : "go".equals(language) ? "package demo\n" + first + "\n" + second
                    : "php".equals(language) ? "<?php\n" + first + "\n" + second
                    : "class Handler {\n" + first + "\n" + second + "\n}";
            String file = "Handler." + language;
            AuditRunContext context = archive(language, Collections.singletonMap(file, source));
            List<SourceMethodBoundary> boundaries = Arrays.asList(boundary(file, "read", source, first, language),
                    boundary(file, "write", source, second, language));
            EntryVariant read = entry(file, "read", source.substring(0, source.indexOf(first)).split("\n", -1).length);
            EntryVariant write = entry(file, "write", source.substring(0, source.indexOf(second)).split("\n", -1).length);
            AuditScopeDefinition flow = flow(read, write);
            AssessmentValidator.ValidationContext validation = validation(flow.unitKey(), read, write);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null, boundaries)) {
                AuditClaimSourceRequirements.bind(validation, Arrays.asList(read, write), flow, session);
                assertEquals(2, validation.getSourceRequirements().size(), language);
                assertEquals(1, validation.getClaimSourceRequirements().get("read").size());
                assertEquals(1, validation.getClaimSourceRequirements().get("write").size());
                assertEquals(2, validation.getClaimSourceRequirements().get("relation").size());
                SourceEvidenceBundle readReceipt = session.readEntryMethod(file, "read", read.getStartLine(), 24000);
                SourceEvidenceBundle writeReceipt = session.readEntryMethod(file, "write", write.getStartLine(), 24000);
                SourceEvidenceRequirement readTarget = validation.getSourceRequirements().get(validation.getClaimSourceRequirements().get("read").get(0));
                SourceEvidenceRequirement writeTarget = validation.getSourceRequirements().get(validation.getClaimSourceRequirements().get("write").get(0));
                assertEquals("RESOLVED", readTarget.getResolution(), language);
                assertTrue(readTarget.coveredBy(readReceipt), language); assertFalse(readTarget.coveredBy(writeReceipt), language);
                assertFalse(writeTarget.coveredBy(readReceipt), language); assertTrue(writeTarget.coveredBy(writeReceipt), language);
                assertFalse(new ObjectMapper().writeValueAsString(validation.getSourceRequirements()).contains("deliveryReceiptId"));
            }
        }
    }

    @Test
    void downstreamObservationsBecomeAdditionalObligationsRatherThanReceipts() throws Exception {
        Map<String, String> sources = new LinkedHashMap<String, String>();
        sources.put("Handler.java", "class Handler { void read() { service.dispatch(); } void write() { service.dispatch(); } }");
        sources.put("Store.java", "class Store { void dispatch() { repository.save(); } }");
        AuditRunContext context = archive("downstream", sources);
        EntryVariant read = entry("Handler.java", "read", 1); EntryVariant write = entry("Handler.java", "write", 1);
        AuditScopeDefinition flow = flow(read, write);
        Map<String, Object> observed = new LinkedHashMap<String, Object>();
        observed.put("entryKey", read.getEntryKey()); observed.put("file", "Store.java"); observed.put("line", 1);
        observed.put("methodName", "dispatch"); observed.put("methodRef", "Store#dispatch"); flow.getObservations().add(observed);
        AssessmentValidator.ValidationContext validation = validation(flow.unitKey(), read, write);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditClaimSourceRequirements.bind(validation, Arrays.asList(read, write), flow, session);
            assertEquals(3, validation.getClaimSourceRequirements().get("read").size());
            assertEquals(1, validation.getClaimSourceRequirements().get("write").size());
            assertEquals(4, validation.getClaimSourceRequirements().get("relation").size());
            assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "Store.java".equals(target.getFile())
                    && "dispatch".equals(target.getMethodName()) && "RESOLVED".equals(target.getResolution())));
            assertTrue(validation.getTrustedReceipts().isEmpty()); assertTrue(validation.getFinalInputReceiptIds().isEmpty());
            assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "CALL_MAPPING_PATH_OR_REFS_MISSING".equals(target.getReasonCode())));
            flow.setVersion("snapshot-flow-scope/2.7"); AssessmentValidator.ValidationContext historical = validation(flow.unitKey(), read, write);
            AuditClaimSourceRequirements.bind(historical, Arrays.asList(read, write), flow, session);
            assertEquals(2, historical.getClaimSourceRequirements().get("read").size());
            assertEquals(3, historical.getClaimSourceRequirements().get("relation").size());
            assertTrue(historical.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
        }
    }

    @Test
    void missingWorkerBoundaryAndAmbiguousJavaMethodsRemainUnresolved() throws Exception {
        Map<String, String> files = new LinkedHashMap<String, String>();
        files.put("Handler.py", "def read():\n    return None\n");
        files.put("Handler.java", "class Handler { void read() {} void read(int value) {} }");
        AuditRunContext context = archive("missing", files);
        for (String file : files.keySet()) {
            EntryVariant entry = entry(file, "read", 1);
            AssessmentValidator.ValidationContext validation = validation(entry.getEntryKey(), entry, entry);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditClaimSourceRequirements.bind(validation, Collections.singletonList(entry), null, session);
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "UNRESOLVED".equals(target.getResolution())));
            }
        }
    }

    @Test
    void targetLimitIsAnUnresolvedObligationNotSilentTruncation() throws Exception {
        StringBuilder source = new StringBuilder("class Handler { void read() {} void write() {}\n");
        for (int index = 0; index < 130; index++) source.append("void helper").append(index).append("() {}\n");
        source.append("}"); AuditRunContext context = archive("limit", Collections.singletonMap("Handler.java", source.toString()));
        EntryVariant read = entry("Handler.java", "read", 1); EntryVariant write = entry("Handler.java", "write", 1);
        AuditScopeDefinition flow = flow(read, write);
        for (int index = 0; index < 130; index++) {
            Map<String, Object> observed = new LinkedHashMap<String, Object>();
            observed.put("entryKey", read.getEntryKey()); observed.put("file", "Handler.java");
            observed.put("methodName", "helper" + index); observed.put("line", index + 2); flow.getObservations().add(observed);
        }
        AssessmentValidator.ValidationContext validation = validation(flow.unitKey(), read, write);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditClaimSourceRequirements.bind(validation, Arrays.asList(read, write), flow, session);
            assertEquals(128, validation.getSourceRequirements().size());
            SourceEvidenceRequirement limit = validation.getSourceRequirements().values().stream()
                    .filter(target -> "SOURCE_TARGET_LIMIT".equals(target.getReasonCode())).findFirst().get();
            assertEquals("UNRESOLVED", limit.getResolution());
            assertTrue(validation.getClaimSourceRequirements().get("relation").contains(limit.getTargetId()));
        }
    }

    @Test
    void resourceAndRepositoryDeclarationsAreEntryBoundAndKeysReuseTheirEnclosingEntityTarget() throws Exception {
        Map<String, String> files = businessFiles(); AuditRunContext context = archive("business", files);
        EntryVariant read = entry("Handler.java", "read", 1); EntryVariant write = entry("Handler.java", "write", 1);
        AuditScopeDefinition scope = businessFlow(files, read, write);
        scope.setVersion("snapshot-flow-scope/2.8");
        AssessmentValidator.ValidationContext validation = validation(scope.unitKey(), read, write);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditClaimSourceRequirements.bind(validation, Arrays.asList(read, write), scope, session);
            assertEquals(4, validation.getSourceRequirements().size());
            assertEquals(3, validation.getClaimSourceRequirements().get("read").size());
            assertEquals(3, validation.getClaimSourceRequirements().get("write").size());
            assertEquals(4, validation.getClaimSourceRequirements().get("relation").size());
            SourceEvidenceBundle handler = session.readEntryRange("Handler.java", 1, 1, Integer.MAX_VALUE, 24000);
            for (SourceEvidenceRequirement requirement : validation.getSourceRequirements().values()) {
                assertEquals("RESOLVED", requirement.getResolution());
                assertEquals("Handler.java".equals(requirement.getFile()), requirement.coveredBy(handler));
                if (!"Handler.java".equals(requirement.getFile()))
                    assertTrue(requirement.coveredBy(session.readEntryRange(requirement.getFile(), 1, 1, Integer.MAX_VALUE, 24000)));
            }
            assertFalse(new ObjectMapper().writeValueAsString(validation.getSourceRequirements()).contains("deliveryReceiptId"));
            AuditScopeDefinition restored = new ObjectMapper().readValue(new ObjectMapper().writeValueAsBytes(scope), AuditScopeDefinition.class);
            AssessmentValidator.ValidationContext recovered = validation(restored.unitKey(), read, write);
            AuditClaimSourceRequirements.bind(recovered, Arrays.asList(read, write), restored, session);
            assertEquals(validation.getSourceRequirements(), recovered.getSourceRequirements());
            assertEquals(validation.getClaimSourceRequirements(), recovered.getClaimSourceRequirements());
        }
    }

    @Test
    void currentBusinessScopeWithoutUseOriginsRetainsAnUnresolvedObligation() throws Exception {
        Map<String, String> files = businessFiles(); AuditRunContext context = archive("business-no-origins", files);
        EntryVariant read = entry("Handler.java", "read", 1); EntryVariant write = entry("Handler.java", "write", 1);
        AuditScopeDefinition scope = businessFlow(files, read, write);
        AssessmentValidator.ValidationContext validation = validation(scope.unitKey(), read, write);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditClaimSourceRequirements.bind(validation, Arrays.asList(read, write), scope, session);
            assertEquals(5, validation.getSourceRequirements().size());
            SourceEvidenceRequirement gap = validation.getSourceRequirements().values().stream()
                    .filter(target -> "VALUE_ORIGIN_ROOTS_MISSING_OR_INVALID".equals(target.getReasonCode())).findFirst().get();
            assertEquals("UNRESOLVED", gap.getResolution());
            for (String claim : Arrays.asList("read", "write", "relation"))
                assertTrue(validation.getClaimSourceRequirements().get(claim).contains(gap.getTargetId()));
            assertEquals(4, validation.getSourceRequirements().values().stream()
                    .filter(target -> "RESOLVED".equals(target.getResolution())).count());
        }
    }

    @Test
    void invalidBusinessLocationsCannotFallBackToTheCompleteHandler() throws Exception {
        for (String failure : Arrays.asList("HASH", "RANGE", "BYTE", "MISSING", "KEY", "DECLARATION", "TYPE", "OBSERVATION_LINE")) {
            Map<String, String> files = businessFiles(); AuditRunContext context = archive("invalid-" + failure, files);
            EntryVariant read = entry("Handler.java", "read", 1); EntryVariant write = entry("Handler.java", "write", 1);
            AuditScopeDefinition scope = businessFlow(files, read, write);
            Map<String, Object> observation = scope.getObservations().get(0);
            BusinessRelationFacts.Resource resource = (BusinessRelationFacts.Resource) observation.get("resource");
            if ("HASH".equals(failure)) resource.getSource().setSourceSha256(String.join("", Collections.nCopies(64, "0")));
            if ("RANGE".equals(failure)) resource.getSource().setColumn(resource.getSource().getColumn() + 1);
            if ("BYTE".equals(failure)) resource.getSource().setByteStart(resource.getSource().getByteStart() + 1);
            if ("MISSING".equals(failure)) resource.getSource().setFile("Missing.java");
            if ("KEY".equals(failure)) resource.getKeys().get(0).setSource(anchor(files, "Repository.java", "interface Repository {}"));
            if ("DECLARATION".equals(failure)) observation.remove("operation");
            if ("OBSERVATION_LINE".equals(failure)) observation.put("line", 1.5);
            if ("TYPE".equals(failure)) {
                Map<String, Object> raw = new ObjectMapper().convertValue(resource, Map.class);
                ((Map<String, Object>) raw.get("source")).put("byteStart", 1.5); observation.put("resource", raw);
            }
            AssessmentValidator.ValidationContext validation = validation(scope.unitKey(), read, write);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                AuditClaimSourceRequirements.bind(validation, Arrays.asList(read, write), scope, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "UNRESOLVED".equals(target.getResolution())), failure);
                assertTrue(validation.getClaimSourceRequirements().get("read").stream()
                        .map(validation.getSourceRequirements()::get).anyMatch(target -> "UNRESOLVED".equals(target.getResolution())), failure);
                assertTrue(validation.getClaimSourceRequirements().get("relation").containsAll(validation.getClaimSourceRequirements().get("read")));
            }
        }
    }

    @Test
    void declarationTargetLimitRetainsAnUnresolvedRequirement() throws Exception {
        Map<String, String> files = businessFiles(); AuditRunContext context = archive("business-limit", files);
        EntryVariant read = entry("Handler.java", "read", 1); EntryVariant write = entry("Handler.java", "write", 1);
        AuditScopeDefinition scope = businessFlow(files, read, write);
        Map<String, Object> prototype = scope.getObservations().get(0); scope.getObservations().clear();
        for (int index = 0; index < 130; index++) {
            Map<String, Object> observation = new ObjectMapper().convertValue(prototype, Map.class);
            Map<String, Object> resource = (Map<String, Object>) observation.get("resource");
            ((Map<String, Object>) resource.get("source")).put("file", "Missing" + index + ".java");
            scope.getObservations().add(observation);
        }
        AssessmentValidator.ValidationContext validation = validation(scope.unitKey(), read, write);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditClaimSourceRequirements.bind(validation, Arrays.asList(read, write), scope, session);
            assertEquals(128, validation.getSourceRequirements().size());
            SourceEvidenceRequirement limit = validation.getSourceRequirements().values().stream()
                    .filter(target -> "SOURCE_TARGET_LIMIT".equals(target.getReasonCode())).findFirst().get();
            assertTrue(validation.getClaimSourceRequirements().get("read").contains(limit.getTargetId()));
            assertTrue(validation.getClaimSourceRequirements().get("relation").contains(limit.getTargetId()));
        }
    }

    @Test
    void declarationValidationReadBudgetCountsWholeFileWorkAndDoesNotPretendDelivery() throws Exception {
        Map<String, String> files = businessFiles(); StringBuilder entity = new StringBuilder("class Order {\n");
        for (int index = 0; index < 10; index++) entity.append("long key").append(index).append(";\n");
        entity.append("}\n"); files.put("Order.java", entity.toString() + String.join("", Collections.nCopies(7 * 1024, String.join("", Collections.nCopies(1024, " ")))));
        AuditRunContext context = archive("business-read-limit", files);
        EntryVariant read = entry("Handler.java", "read", 1); EntryVariant write = entry("Handler.java", "write", 1);
        AuditScopeDefinition scope = businessFlow(files, read, write);
        for (Map<String, Object> observation : scope.getObservations()) {
            BusinessRelationFacts.Resource resource = (BusinessRelationFacts.Resource) observation.get("resource");
            resource.setSource(anchor(files, "Order.java", entity.toString())); resource.getKeys().clear();
            for (int index = 0; index < 10; index++) {
                BusinessRelationFacts.Key key = new BusinessRelationFacts.Key(); key.setField("key" + index); key.setKind("ID");
                key.setDeclaredType("long"); key.setSource(anchor(files, "Order.java", "long key" + index + ";")); resource.getKeys().add(key);
            }
        }
        AssessmentValidator.ValidationContext validation = validation(scope.unitKey(), read, write);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditClaimSourceRequirements.bind(validation, Arrays.asList(read, write), scope, session);
            assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "BUSINESS_SOURCE_READ_LIMIT".equals(target.getReasonCode())));
            assertTrue(validation.getClaimSourceRequirements().get("relation").stream().map(validation.getSourceRequirements()::get)
                    .anyMatch(target -> "BUSINESS_SOURCE_READ_LIMIT".equals(target.getReasonCode())));
        }
    }

    private Map<String, String> businessFiles() {
        Map<String, String> files = new LinkedHashMap<String, String>();
        files.put("Handler.java", "class Handler { void read() { repo.findById(id); } void write() { repo.save(order); } }");
        files.put("Order.java", "// 中文\r\nclass Order {\r\n Long id;\r\n}\r\n");
        files.put("Repository.java", "interface Repository {}\n"); return files;
    }

    private AuditScopeDefinition businessFlow(Map<String, String> files, EntryVariant read, EntryVariant write) {
        AuditScopeDefinition scope = flow(read, write);
        for (EntryVariant entry : Arrays.asList(read, write)) {
            BusinessRelationFacts.Resource resource = new BusinessRelationFacts.Resource(); resource.setResourceId("entity:order");
            resource.setSource(anchor(files, "Order.java", files.get("Order.java").contains("Long id;") ? "class Order {\r\n Long id;\r\n}" : "class Order {"));
            BusinessRelationFacts.Key key = new BusinessRelationFacts.Key(); key.setField("id"); key.setKind("ID"); key.setDeclaredType("Long");
            if (files.get("Order.java").contains("Long id;")) key.setSource(anchor(files, "Order.java", "Long id;"));
            if (key.getSource() != null) resource.getKeys().add(key);
            BusinessRelationFacts.Operation operation = new BusinessRelationFacts.Operation(); operation.setResourceId(resource.getResourceId());
            String method = entry.getLegacyEntry().getMethodName(); operation.setMethodName(method); operation.setMethodLine(1);
            operation.setSource(anchor(files, "Handler.java", "read".equals(method) ? "repo.findById(id)" : "repo.save(order)"));
            operation.setRepositorySource(anchor(files, "Repository.java", "interface Repository {}"));
            Map<String, Object> observation = new LinkedHashMap<String, Object>(); observation.put("entryKey", entry.getEntryKey());
            observation.put("file", "Handler.java"); observation.put("methodName", method); observation.put("line", 1);
            observation.put("kind", "DECLARED_REPOSITORY_ENTITY_OPERATION"); observation.put("resource", resource); observation.put("operation", operation);
            scope.getObservations().add(observation);
        }
        return scope;
    }

    private BusinessRelationFacts.Source anchor(Map<String, String> files, String file, String selected) {
        String text = files.get(file); int character = text.indexOf(selected); assertTrue(character >= 0);
        int start = text.substring(0, character).getBytes(StandardCharsets.UTF_8).length;
        int end = start + selected.getBytes(StandardCharsets.UTF_8).length;
        SourceEvidenceBundle metadata = SourceEvidenceBundle.fromByteRange("fixture", file, text.getBytes(StandardCharsets.UTF_8), start, end, 1);
        BusinessRelationFacts.Source source = new BusinessRelationFacts.Source(); source.setFile(file); source.setSourceSha256(metadata.getSourceSha256());
        source.setByteStart(start); source.setByteEndExclusive(end); source.setLine(metadata.getExtractedRange().getStartLine());
        source.setColumn(metadata.getExtractedRange().getStartColumn()); source.setEndLine(metadata.getExtractedRange().getEndLine());
        source.setEndColumnExclusive(metadata.getExtractedRange().getEndColumnExclusive()); source.setNodeKind("Declaration"); return source;
    }

    private AuditRunContext archive(String name, Map<String, String> files) throws Exception {
        Path path = directory.resolve(name + ".zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(path))) {
            for (Map.Entry<String, String> file : files.entrySet()) {
                output.putNextEntry(new ZipEntry(file.getKey())); output.write(file.getValue().getBytes(StandardCharsets.UTF_8)); output.closeEntry();
            }
        }
        AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setArtifactRef(path.toString());
        context.setProjectId(7L); context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L);
        context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(path)));
        context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2"); context.setFactsDigest("facts");
        context.setPolicyDigest("policy"); context.setConfigDigest("config"); context.setModelFingerprint("model");
        context.setPromptDigest("prompt"); context.setSkillDigest("skills"); context.setToolsetDigest("tools");
        context.setEvaluationMode("mock"); return context;
    }

    private EntryVariant entry(String file, String name, int line) {
        EntryRecord entry = new EntryRecord(); entry.setLogicalId(file + "#" + name); entry.setFilePath(file);
        entry.setMethodName(name); entry.setLine(line); entry.setHttpMethod("GET"); entry.setRoute("/" + name); return EntryVariant.from(3L, entry);
    }

    private AuditScopeDefinition flow(EntryVariant read, EntryVariant write) {
        AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(3L); scope.setKind("FLOW");
        scope.setResourceCandidate("candidate"); scope.setEntryKeys(Arrays.asList(read.getEntryKey(), write.getEntryKey())); return scope;
    }

    private AssessmentValidator.ValidationContext validation(String scope, EntryVariant read, EntryVariant write) {
        AssessmentValidator.ValidationContext validation = new AssessmentValidator.ValidationContext(); validation.setScope(scope);
        for (String name : Arrays.asList("read", "write", "relation")) {
            AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId(name);
            claim.setSubjectRef("relation".equals(name) ? "flow-execution-subjects" : "entry:" + ("read".equals(name) ? read : write).getEntryKey());
            validation.getRequiredClaims().add(claim);
        }
        return validation;
    }

    private SourceMethodBoundary boundary(String file, String name, String source, String body, String language) {
        SourceMethodBoundary boundary = new SourceMethodBoundary(); boundary.setContractVersion(2); boundary.setFile(file);
        boundary.setMethodName(name); boundary.setQualifiedName(file + "#" + name);
        int start = source.indexOf(body); boundary.setByteStart(source.substring(0, start).getBytes(StandardCharsets.UTF_8).length);
        boundary.setByteEndExclusive(source.substring(0, start + body.length()).getBytes(StandardCharsets.UTF_8).length);
        boundary.setSourceSha256(SourceEvidenceBundle.sha256(source.getBytes(StandardCharsets.UTF_8)));
        boundary.setParser("go".equals(language) ? "go/parser" : "py".equals(language) ? "python/ast"
                : "php".equals(language) ? "nikic/php-parser" : "cs".equals(language) ? "roslyn" : "ts".equals(language) ? "typescript-api" : "javaparser");
        boundary.setParserVersion("contract-fixture/1"); boundary.setParseStatus("PARSED"); boundary.setBodyState("BODY_PRESENT"); return boundary;
    }

    private String method(String language, String name) {
        if ("py".equals(language)) return "def " + name + "():\n    return None\n";
        if ("ts".equals(language) || "php".equals(language)) return "function " + name + "() {}";
        if ("go".equals(language)) return "func " + name + "() {}";
        return "void " + name + "() {}";
    }
}
