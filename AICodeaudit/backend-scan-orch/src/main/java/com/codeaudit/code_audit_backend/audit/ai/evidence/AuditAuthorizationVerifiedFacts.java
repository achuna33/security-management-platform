package com.codeaudit.code_audit_backend.audit.ai.evidence;

import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class AuditAuthorizationVerifiedFacts extends AbstractMap<String, Object> {
    static final String VERSION = "authorization-verified-semantics/2";
    private final Map<String, Object> values;

    AuditAuthorizationVerifiedFacts(Map<String, Object> facts, AuditScopeDefinition scope,
            AuthorizationPolicyPack policy) {
        Map<String, Object> bound = new LinkedHashMap<String, Object>(facts);
        bound.put("scopeDigest", AuditRunContext.digest(scope));
        bound.put("policyDigest", policy == null ? null : policy.digest());
        bound.put("operationRef", scope.getAuthorizationOperation().operationRef(
                scope.getSnapshotId(), scope.getEntryKeys().get(0)));
        values = (Map<String, Object>) freeze(bound);
    }

    static boolean accepts(Map<String, Object> facts, AuditScopeDefinition scope, AuthorizationPolicyPack policy) {
        return facts instanceof AuditAuthorizationVerifiedFacts
                && VERSION.equals(facts.get("version"))
                && AuditRunContext.digest(scope).equals(facts.get("scopeDigest"))
                && java.util.Objects.equals(policy == null ? null : policy.digest(), facts.get("policyDigest"));
    }

    @Override
    public Set<Entry<String, Object>> entrySet() {
        return values.entrySet();
    }

    private static Object freeze(Object value) {
        if (value instanceof Map) {
            Map<String, Object> result = new LinkedHashMap<String, Object>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                result.put(String.valueOf(entry.getKey()), freeze(entry.getValue()));
            }
            return Collections.unmodifiableMap(result);
        }
        if (value instanceof List) {
            List<Object> result = new ArrayList<Object>();
            for (Object item : (List<?>) value) result.add(freeze(item));
            return Collections.unmodifiableList(result);
        }
        return value;
    }
}
