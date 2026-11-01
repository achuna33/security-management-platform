package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.EntryPatrolAnswerParser;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * AUTH_BYPASS 守门双通路（第7轮修复）：① authz_present=否（鉴权不存在）
 * ② client_trust_violation=是（鉴权存在但信任客户端输入——如角色从请求头取）。
 */
class EntryPatrolAuthzBypassDualPathTest {

    @Test
    void authzBypassWithTrustViolationPassesGuard() {
        // 鉴权存在但信任请求头角色 → 应通过（控制存在但可被伪造=绕过）
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"AUTH_BYPASS\","
                + "\"authz_present\":\"是\",\"client_trust_violation\":\"是\","
                + "\"risk_evidence\":\"中间件存在但角色从 X-User-Role 请求头取，客户端可控任意伪造管理员角色实现鉴权绕过攻击\"}");
        assertNull(EntryPatrolOrchestrator.evidenceGuard(parsed),
                "AUTH_BYPASS + authz=是 + client_trust=是 应通过（双通路②）");
    }

    @Test
    void authzBypassWithAuthzAbsentStillPasses() {
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"AUTH_BYPASS\","
                + "\"authz_present\":\"否\",\"authz_evidence\":{\"layers\":[\"NOT_FOUND\"],\"detail\":\"已检索全库零命中\"},"
                + "\"risk_evidence\":\"全库无鉴权配置，匿名可达管理面，SecurityConfig/Filter/web.xml 零命中确认角色完全缺失\"}");
        assertNull(EntryPatrolOrchestrator.evidenceGuard(parsed),
                "AUTH_BYPASS + authz=否 应通过（原有通路①）");
    }

    @Test
    void authzBypassWithoutEitherSignalIsBlocked() {
        // authz=是 + client_trust=否 → 既非鉴权缺失也非信任违规，应拦截
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(
                "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"AUTH_BYPASS\","
                + "\"authz_present\":\"是\",\"client_trust_violation\":\"否\","
                + "\"risk_evidence\":\"鉴权存在且不信任客户端输入的测试文本长度超过三十个字符\"}");
        assertNotNull(EntryPatrolOrchestrator.evidenceGuard(parsed),
                "AUTH_BYPASS + authz=是 + trust=否 应被拦截");
    }
}
