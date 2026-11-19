package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;

final class AuditPythonFactPresentation {
    static final String VERSION = "python-same-input-fact-references/1";
    static final String DECLARATION_VERSION = "python-same-input-fact-references/2";
    static final String CONTRACT = "Resolve pythonInitializationRecheck.sourceFactRef in this flow.sourceFactTable; the full fact is present in the same input and its AuditRunContext digest must match sourceFactDigest. References do not change source obligations or proof qualification.";
    static final String DECLARATION_CONTRACT = "Resolve sourceFactRef in any python*Recheck field in this flow.sourceFactTable; each complete fact is present in the same input and its AuditRunContext digest must match sourceFactDigest. Declaration initializationDigest binds the complete initialization fact. References do not change source obligations, unresolved status or proof qualification.";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    static Object flow(AuditScopeDefinition scope) {
        if (scope == null || scope.getObservations() == null || scope.getObservations().stream().noneMatch(observation -> eligible(observation) != null)) return scope;
        Map<String, Object> presented = MAPPER.convertValue(scope, Map.class);
        List<Map<String, Object>> observations = (List<Map<String, Object>>) presented.get("observations");
        if (observations == null) return scope;
        Map<String, Integer> counts = new HashMap<String, Integer>();
        for (Map<String, Object> observation : observations) {
            Map<String, Object> fact = eligible(observation);
            if (fact != null) counts.merge(AuditRunContext.digest(fact), 1, Integer::sum);
        }
        Map<String, Object> table = new TreeMap<String, Object>();
        for (Map<String, Object> observation : observations) {
            Map<String, Object> fact = eligible(observation);
            if (fact == null) continue;
            String digest = AuditRunContext.digest(fact);
            if (counts.get(digest) < 2) continue;
            String reference = "pythonInitializationRecheck:" + digest;
            table.put(reference, fact);
            Map<String, Object> pointer = new TreeMap<String, Object>();
            pointer.put("sourceFactRef", reference); pointer.put("sourceFactDigest", digest);
            pointer.put("version", fact.get("version")); pointer.put("status", fact.get("status"));
            observation.put("pythonInitializationRecheck", pointer);
        }
        Map<String, Integer> declarationCounts = new HashMap<String, Integer>();
        for (Map<String, Object> observation : observations) {
            Map<String, Object> fact = eligibleDeclaration(observation);
            if (fact != null) declarationCounts.merge(AuditRunContext.digest(fact), 1, Integer::sum);
        }
        boolean sharedDeclarations = false;
        for (Map<String, Object> observation : observations) {
            Map<String, Object> fact = eligibleDeclaration(observation);
            if (fact == null) continue;
            String digest = AuditRunContext.digest(fact);
            if (declarationCounts.get(digest) < 2) continue;
            String reference = "pythonDependencyDeclarationRecheck:" + digest;
            table.put(reference, fact);
            Map<String, Object> pointer = new TreeMap<String, Object>();
            pointer.put("sourceFactRef", reference); pointer.put("sourceFactDigest", digest);
            pointer.put("version", fact.get("version")); pointer.put("status", fact.get("status"));
            pointer.put("initializationDigest", fact.get("initializationDigest"));
            observation.put("pythonDependencyDeclarationRecheck", pointer);
            sharedDeclarations = true;
        }
        Set<String> otherFields = new TreeSet<String>();
        for (Map<String, Object> observation : observations) if (Arrays.asList(AuditPythonAuthorizationPlanner.DECLARATION_VERSION, AuditPythonAuthorizationPlanner.VERSION).contains(observation.get("sourceContract"))) {
            for (String name : observation.keySet()) if (name.startsWith("python") && name.endsWith("Recheck") && !Arrays.asList("pythonInitializationRecheck", "pythonDependencyDeclarationRecheck").contains(name)) otherFields.add(name);
        }
        for (String field : otherFields) {
            Map<String, Integer> fieldCounts = new HashMap<String, Integer>();
            for (Map<String, Object> observation : observations) {
                Map<String, Object> fact = eligibleOtherFact(observation, field);
                if (fact != null) fieldCounts.merge(AuditRunContext.digest(fact), 1, Integer::sum);
            }
            for (Map<String, Object> observation : observations) {
                Map<String, Object> fact = eligibleOtherFact(observation, field);
                if (fact == null) continue;
                String digest = AuditRunContext.digest(fact);
                if (fieldCounts.get(digest) < 2) continue;
                String reference = field + ":" + digest;
                table.put(reference, fact);
                Map<String, Object> pointer = new TreeMap<String, Object>();
                pointer.put("sourceFactRef", reference); pointer.put("sourceFactDigest", digest);
                pointer.put("version", fact.get("version")); pointer.put("status", fact.get("status"));
                observation.put(field, pointer);
                sharedDeclarations = true;
            }
        }
        if (!table.isEmpty()) {
            presented.put("factPresentationVersion", sharedDeclarations ? DECLARATION_VERSION : VERSION);
            presented.put("factReferenceContract", sharedDeclarations ? DECLARATION_CONTRACT : CONTRACT);
            presented.put("sourceFactTable", table);
        }
        return table.isEmpty() ? scope : presented;
    }

    private static Map<String, Object> eligibleOtherFact(Map<String, Object> observation, String field) {
        if (!Arrays.asList(AuditPythonAuthorizationPlanner.DECLARATION_VERSION, AuditPythonAuthorizationPlanner.VERSION).contains(observation.get("sourceContract")) || !(observation.get(field) instanceof Map)) return null;
        Map<String, Object> fact = (Map<String, Object>) observation.get(field);
        return fact.get("version") instanceof String && fact.get("status") instanceof String && !fact.containsKey("sourceFactRef") ? fact : null;
    }

    private static Map<String, Object> eligibleDeclaration(Map<String, Object> observation) {
        if (!Arrays.asList(AuditPythonAuthorizationPlanner.DECLARATION_VERSION, AuditPythonAuthorizationPlanner.VERSION).contains(observation.get("sourceContract")) || !(observation.get("pythonDependencyDeclarationRecheck") instanceof Map)
                || !(observation.get("pythonInitializationRecheck") instanceof Map)) return null;
        Map<String, Object> fact = (Map<String, Object>) observation.get("pythonDependencyDeclarationRecheck");
        Map<String, Object> initialization = (Map<String, Object>) observation.get("pythonInitializationRecheck");
        Object digest = initialization.containsKey("sourceFactRef") ? initialization.get("sourceFactDigest") : AuditRunContext.digest(initialization);
        return AuditPythonDependencyDeclarations.VERSION.equals(fact.get("version")) && "PARTIAL".equals(fact.get("status"))
                && digest.equals(fact.get("initializationDigest")) && !fact.containsKey("sourceFactRef") ? fact : null;
    }

    private static Map<String, Object> eligible(Map<String, Object> observation) {
        if (!Arrays.asList(AuditPythonAuthorizationPlanner.CONTROL_STATE_VERSION, AuditPythonAuthorizationPlanner.REQUEST_VERSION, AuditPythonAuthorizationPlanner.DECLARATION_VERSION, AuditPythonAuthorizationPlanner.VERSION).contains(observation.get("sourceContract"))) return null;
        Object raw = observation.get("pythonInitializationRecheck");
        if (!(raw instanceof Map)) return null;
        Map<String, Object> fact = (Map<String, Object>) raw;
        return AuditPythonInitialization.VERSION.equals(fact.get("version")) && "PARTIAL".equals(fact.get("status"))
                && !fact.containsKey("sourceFactRef") ? fact : null;
    }
}
