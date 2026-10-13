package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-127（AVUL-SAST-00016209）回归：外层补码轮判定不再以「本轮跑过内层图」为由短路。
 * 事故形态：内层 Agent 图第 4 轮纯文本输出（无工具调用）提前收束 → 结构化补全产出
 * 「还不确定～」+ requested_methods（5 个类 FQN）→ 旧 {@code !innerGraph} 守卫跳过外层补码
 * → SUPPLEMENT_UNRESOLVED 落「需要人工复核」，而制品内文件全部可取（supply_gap 告警）。
 */
class HitDefectAuditOuterSupplementFallbackTest {

    /** 事故原样形态：结构化补全后的模型 JSON，点名类 FQN（无方法括号）。 */
    private static final String UNCERTAIN_WITH_CLASS_REQUEST = "{\"is_vulnerable\":\"还不确定～\","
            + "\"status\":\"processing\",\"need_more_information\":true,"
            + "\"requested_methods\":[\"org.jeecg.modules.message.controller.SysMessageTemplateController\","
            + "\"org.jeecg.modules.message.util.PushMsgUtil\"]}";

    /** 事故原样形态：内层图第 4 轮的纯文本输出（进度叙述，非 JSON）。 */
    private static final String INNER_GRAPH_PLAIN_TEXT =
            "已补充关键上游：sendTemplateMessage 有 5 个调用方（含 2 个 Controller）。"
                    + "继续沿断链方向扩展 ByHash 包装方法与 Controller 入口：";

    @Test
    void 内层图收束后模型点名类FQN_外层补码轮仍应触发() {
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                AiAuditAnswerParser.parse(UNCERTAIN_WITH_CLASS_REQUEST);
        assertTrue(HitDefectAuditOrchestrator.shouldRunOuterSupplementRound(
                false, parsed, 0, 4));
    }

    @Test
    void 高危放宽轮次预算内_后续轮仍可补() {
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                AiAuditAnswerParser.parse(UNCERTAIN_WITH_CLASS_REQUEST);
        assertTrue(HitDefectAuditOrchestrator.shouldRunOuterSupplementRound(
                false, parsed, 1, 4));
        assertTrue(HitDefectAuditOrchestrator.shouldRunOuterSupplementRound(
                false, parsed, 2, 4));
    }

    @Test
    void 预算末轮不再发起补码() {
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                AiAuditAnswerParser.parse(UNCERTAIN_WITH_CLASS_REQUEST);
        assertFalse(HitDefectAuditOrchestrator.shouldRunOuterSupplementRound(
                false, parsed, 3, 4));
    }

    @Test
    void 超时截断不发起补码() {
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                AiAuditAnswerParser.parse(UNCERTAIN_WITH_CLASS_REQUEST);
        assertFalse(HitDefectAuditOrchestrator.shouldRunOuterSupplementRound(
                true, parsed, 0, 4));
    }

    @Test
    void 终局结论不再补码_即使残留requested_methods() {
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(
                "{\"is_vulnerable\":\"存在漏洞！\",\"status\":\"processing\","
                        + "\"need_more_information\":true,"
                        + "\"requested_methods\":[\"org.example.Foo.bar()V\"]}");
        assertFalse(HitDefectAuditOrchestrator.shouldRunOuterSupplementRound(
                false, parsed, 0, 4));
    }

    @Test
    void 纯文本进度叙述本身不触发补码_需先经结构化补全显形() {
        AiAuditAnswerParser.ParsedAiAnswer parsed =
                AiAuditAnswerParser.parse(INNER_GRAPH_PLAIN_TEXT);
        assertFalse(HitDefectAuditOrchestrator.shouldRunOuterSupplementRound(
                false, parsed, 0, 4));
    }

    @Test
    void parsed为null不触发补码() {
        assertFalse(HitDefectAuditOrchestrator.shouldRunOuterSupplementRound(
                false, null, 0, 4));
    }
}
