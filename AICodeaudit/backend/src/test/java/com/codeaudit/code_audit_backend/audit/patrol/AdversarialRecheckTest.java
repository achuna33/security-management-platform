package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-E（TODO-217）：对抗复核解析与 prompt 纪律回归。
 */
class AdversarialRecheckTest {

    @Test
    void 裁决解析_三值与围栏容错() {
        AdversarialRecheckService.RecheckResult sustain = AdversarialRecheckService.parseVerdict(
                "{\"verdict\":\"sustain\",\"refutation_evidence\":\"核验无误：检索无防护遗漏\","
                        + "\"missed_control_ref\":null}");
        assertNotNull(sustain);
        assertTrue(sustain.isSustain());
        assertFalse(sustain.isOverturn());

        AdversarialRecheckService.RecheckResult overturn = AdversarialRecheckService.parseVerdict(
                "```json\n{\"verdict\":\"overturn\",\"refutation_evidence\":\"AuthInterceptor#preHandle L45 "
                        + "已校验 token，一审遗漏\",\"missed_control_ref\":\"AuthInterceptor.java:45\"}\n```");
        assertNotNull(overturn, "围栏形态应容错解析");
        assertTrue(overturn.isOverturn());
        assertEquals("AuthInterceptor.java:45", overturn.missedControlRef);

        AdversarialRecheckService.RecheckResult uncertain = AdversarialRecheckService.parseVerdict(
                "{\"verdict\":\"UNCERTAIN\",\"refutation_evidence\":\"代码不可得\"}");
        assertNotNull(uncertain);
        assertEquals(AdversarialRecheckService.VERDICT_UNCERTAIN, uncertain.verdict, "大小写归一");
    }

    @Test
    void 裁决解析_非法形态防御() {
        assertNull(AdversarialRecheckService.parseVerdict("{\"verdict\":\"翻案\"}"), "非三值裁决拒绝");
        assertNull(AdversarialRecheckService.parseVerdict("纯文本"));
        assertNull(AdversarialRecheckService.parseVerdict(null));
        assertNull(AdversarialRecheckService.parseVerdict(""));
    }

    @Test
    void 反驳者prompt_只喂结论不喂思考过程() {
        EntryRecord entry = new EntryRecord();
        entry.setRoute("/admin/users");
        entry.setClassName("UserController");
        entry.setMethodName("delete");
        entry.setFilePath("src/UserController.java");

        String prompt = AdversarialRecheckPrompts.buildUserPrompt(entry,
                "{\"verdict\":\"存在漏洞\",\"category\":\"AUTH_BYPASS\"}",
                "[{\"kind\":\"code_ref\",\"ref\":\"UserController.java:20\"}]",
                "coverage=UNKNOWN：提取面内无覆盖注册");

        assertTrue(prompt.contains("存在漏洞"));
        assertTrue(prompt.contains("证据引用"));
        assertTrue(prompt.contains("coverage=UNKNOWN"), "覆盖事实应供给反驳路径 1");
        assertFalse(prompt.contains("思考过程"), "不得携带一审思考过程（防锚定）");
        assertTrue(prompt.contains("推翻"));
    }

    @Test
    void 系统prompt_反驳立场与三值纪律() {
        assertTrue(AdversarialRecheckPrompts.SYSTEM_PROMPT.contains("反驳者"));
        assertTrue(AdversarialRecheckPrompts.SYSTEM_PROMPT.contains("sustain|overturn|uncertain"));
        assertTrue(AdversarialRecheckPrompts.SYSTEM_PROMPT.contains("不得凭直觉翻案"),
                "反驳须有代码证据纪律");
    }

    @Test
    void 主轨道侧prompt_缺陷形态与防锚定() {
        String prompt = AdversarialRecheckPrompts.buildMainTrackUserPrompt(
                "src/AdminServlet.java", "doGet", "AUTH_BYPASS",
                "{\"verdict\":\"存在漏洞！\",\"core_risk_file\":\"src/AdminServlet.java\"}",
                "{\"propagation_path\":\"a→b\"}",
                "coverage=UNKNOWN：提取面内无覆盖注册");

        assertTrue(prompt.contains("主轨道"), "主轨道侧 prompt 应标明来源形态");
        assertTrue(prompt.contains("src/AdminServlet.java"));
        assertTrue(prompt.contains("AUTH_BYPASS"));
        assertTrue(prompt.contains("存在漏洞"), "一审结论须呈现");
        assertTrue(prompt.contains("无 sink"), "控制范式缺陷应提示无 sink 判定主轴");
        assertFalse(prompt.contains("cleanAnswer"), "不得携带一审完整回答（防锚定）");
    }
}
