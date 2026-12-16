package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * W3/TODO-168：跨 run 断点续跑的纯判定与种子整形（零 LLM 调用）。
 * <p>
 * 续跑 = 失败 run 的对话留痕重建为种子、同 runId 续写一次。只救「再来一次有可能成功」的失败：
 * 就地恢复没用过（整 run 至多恢复一次）、不是墙钟/上下文溢出/超时半截答案、失败分类为
 * Provider 致命或空响应/未知致命，且错误文本不含鉴权/计费/模型不存在/参数非法这类确定性失败——
 * 那些再跑一次只会原样失败。
 */
public final class AuditRunResume {

    /** 重试也无济于事的确定性失败（鉴权/计费/模型或端点不存在/参数非法/域名解析不了）——命中即不续跑。 */
    private static final String[] NON_RESUMABLE_MARKERS = {
            "401", "403", "404", "unauthorized", "forbidden", "permission", "not found", "not_found",
            "not exist", "does not exist", "no such model",
            "invalid api key", "invalidapikey", "invalid parameter", "invalidparameter",
            "invalid_request_error", "authentication", "quota", "insufficient", "billing", "balance",
            "unknown host", "unknownhost", "unable to resolve host", "name or service not known",
            "no such host", "nodename nor servname",
            "认证", "鉴权", "不存在", "欠费", "余额"
    };

    private AuditRunResume() {
    }

    /** 失败 outcome 是否可续跑（取消/成功/就地恢复已用一律不续；墙钟与上下文溢出不续）。 */
    public static boolean isResumable(NativeAgentOutcome outcome) {
        if (outcome == null || !StringUtils.hasText(outcome.getError()) || outcome.getRecoveryAttempts() > 0) {
            return false;
        }
        String errorCode = outcome.getErrorCode();
        if (AgentGraphRunner.RUN_WALL_CLOCK_CODE.equals(errorCode)
                || ContextGovernor.CONTEXT_OVERFLOW_CODE.equals(errorCode)
                || AgentFailureClassifier.WIRE_CONTEXT_TOO_LONG.equalsIgnoreCase(errorCode)
                || AgentFailureClassifier.CODE_TIMEOUT_PARTIAL.equals(errorCode)) {
            return false;
        }
        AgentFailureClassifier.FailureKind kind =
                AgentFailureClassifier.classify(errorCode, outcome.getError(), false, false);
        if (kind != AgentFailureClassifier.FailureKind.PROVIDER_FATAL
                && kind != AgentFailureClassifier.FailureKind.UNKNOWN_FATAL) {
            return false;
        }
        String text = outcome.getError().toLowerCase(Locale.ROOT);
        for (String marker : NON_RESUMABLE_MARKERS) {
            if (text.contains(marker)) {
                return false;
            }
        }
        return true;
    }

    /**
     * 留痕里是否已有模型产出（assistant 消息）。没有 = 首次模型调用即失败，没有任何可「续」的
     * 上下文——此时续跑只能是按原 prompt 原样重试，不能套用「基于以上已取得的上下文继续」的
     * 续跑指令（它会紧跟 user 消息形成连续两条 user）。
     */
    public static boolean hasModelOutput(List<AuditLlmMessage> trace) {
        if (trace == null) {
            return false;
        }
        for (AuditLlmMessage message : trace) {
            if (message != null && AuditLlmMessage.ROLE_ASSISTANT.equals(message.getRole())) {
                return true;
            }
        }
        return false;
    }

    /**
     * 修剪悬空工具调用组：assistant(toolCalls) 的任一调用缺 tool 回执、或 tool 回执没有对应的
     * 调用时，OpenAI 兼容协议会报 400。规则：孤儿 tool（没有对应调用）丢弃；未闭合的工具组
     * （assistant 的 toolCalls 缺任一回执，直到下一条非 tool 消息或留痕末尾仍未闭合）整组丢弃——
     * 该条 assistant 与它已到的部分回执一并移除，其后消息照常处理。返回新列表（不改入参），
     * 结果里不会出现缺回执的 assistant(toolCalls)。
     */
    public static List<AuditLlmMessage> closeDanglingToolGroups(List<AuditLlmMessage> trace) {
        List<AuditLlmMessage> out = new ArrayList<AuditLlmMessage>();
        if (trace == null) {
            return out;
        }
        Set<String> pending = new LinkedHashSet<String>();
        int groupStart = -1;
        for (AuditLlmMessage message : trace) {
            if (message == null) {
                continue;
            }
            if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
                if (pending.remove(message.getToolCallId())) {
                    out.add(message);
                    if (pending.isEmpty()) {
                        groupStart = -1;
                    }
                }
                continue;
            }
            if (!pending.isEmpty()) {
                // assistant/user/system 打断了未闭合的工具组：整组连同其后内容截断
                truncateFrom(out, groupStart);
                pending.clear();
                groupStart = -1;
            }
            if (AuditLlmMessage.ROLE_ASSISTANT.equals(message.getRole()) && message.hasToolCalls()) {
                for (AuditLlmToolCall call : message.getToolCalls()) {
                    if (call != null && StringUtils.hasText(call.getId())) {
                        pending.add(call.getId());
                    }
                }
                if (!pending.isEmpty()) {
                    groupStart = out.size();
                }
            }
            out.add(message);
        }
        if (!pending.isEmpty()) {
            truncateFrom(out, groupStart);
        }
        return out;
    }

    /** 续跑种子 = 本轮基础种子（会话历史，可空）+ 失败 run 留痕。 */
    public static List<AuditLlmMessage> buildSeeds(List<AuditLlmMessage> base, List<AuditLlmMessage> trace) {
        List<AuditLlmMessage> seeds = new ArrayList<AuditLlmMessage>();
        if (base != null) {
            seeds.addAll(base);
        }
        if (trace != null) {
            seeds.addAll(trace);
        }
        return seeds;
    }

    private static void truncateFrom(List<AuditLlmMessage> out, int from) {
        if (from >= 0 && from < out.size()) {
            out.subList(from, out.size()).clear();
        }
    }
}
