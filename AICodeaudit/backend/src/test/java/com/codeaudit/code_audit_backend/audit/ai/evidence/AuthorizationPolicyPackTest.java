package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** authorization-policy-pack/1 契约：校验、适用性匹配与摘要稳定性（方案 §5.4）。 */
class AuthorizationPolicyPackTest {

    static AuthorizationPolicyPack validPack() {
        AuthorizationPolicyPack pack = new AuthorizationPolicyPack();
        pack.setPolicyId("order-access");
        pack.setPolicyVersion("v1");
        pack.setEnvironment("PROD");
        pack.setApprover("security-team");
        pack.setApprovedAt("2026-11-20T00:00:00Z");
        AuthorizationPolicyPack.PolicyStatement statement = new AuthorizationPolicyPack.PolicyStatement();
        statement.setId("owner-read");
        statement.setSubjectCondition("本人对象");
        statement.setActions(new ArrayList<String>(Arrays.asList("READ")));
        statement.setEffect("allow");
        pack.setStatements(new ArrayList<>(Arrays.asList(statement)));
        return pack;
    }

    @Test
    void validPackPassesAndDigestStable() {
        AuthorizationPolicyPack pack = validPack();
        assertDoesNotThrow(pack::validate);
        assertEquals(pack.digest(), validPack().digest());
    }

    @Test
    void missingApproverOrEnvironmentRejected() {
        AuthorizationPolicyPack noApprover = validPack();
        noApprover.setApprover(" ");
        assertThrows(IllegalArgumentException.class, noApprover::validate);
        AuthorizationPolicyPack badEnvironment = validPack();
        badEnvironment.setEnvironment("DEV");
        assertThrows(IllegalArgumentException.class, badEnvironment::validate);
        AuthorizationPolicyPack badEffect = validPack();
        badEffect.getStatements().get(0).setEffect("maybe");
        assertThrows(IllegalArgumentException.class, badEffect::validate);
    }

    @Test
    void applicabilityMatchesActionAndResourceButNotCompliance() {
        AuthorizationPolicyPack pack = validPack();
        pack.getStatements().get(0).setObjectKeyCondition("res-orders");
        assertEquals(1, pack.applicable("res-orders", "READ").size());
        assertTrue(pack.applicable("res-orders", "DELETE").isEmpty(), "动作不适用时不得匹配");
        assertTrue(pack.applicable("res-users", "READ").isEmpty(), "资源不适用时不得匹配");
        assertTrue(pack.applicable("orders", "READ").isEmpty());
        assertTrue(pack.applicable("res-order", "READ").isEmpty());
        pack.getStatements().get(0).setObjectKeyCondition(null);
        assertEquals(1, pack.applicable("res-anything", "READ").size());
    }

    @Test
    void statementLimitEnforced() {
        AuthorizationPolicyPack pack = validPack();
        List<AuthorizationPolicyPack.PolicyStatement> statements = new ArrayList<>();
        for (int index = 0; index <= AuthorizationPolicyPack.MAX_STATEMENTS; index++) {
            AuthorizationPolicyPack.PolicyStatement statement = new AuthorizationPolicyPack.PolicyStatement();
            statement.setId("s" + index);
            statement.setActions(new ArrayList<>(Arrays.asList("READ")));
            statement.setEffect("allow");
            statements.add(statement);
        }
        pack.setStatements(statements);
        assertThrows(IllegalArgumentException.class, pack::validate);
    }
}
