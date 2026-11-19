package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.patrol.coverage.EntryFlowExtractor;

/**
 * TODO-212/PR-G（TODO-219）：业务流（FLOW）审计单元 prompt——BUSINESS_LOGIC 的流程粒度。
 *
 * <p>与单入口巡检（EntryPatrolPrompts）的分工：单入口粒度看不到「跳步」「检查与扣减
 * 非原子」这类跨操作缺陷；本单元把同资源写操作组（状态迁移步骤）整体呈给 Agent，
 * 输出沿用巡检 JSON schema——结论经同一 conclude（证据护栏 + persistFinding）链路。</p>
 */
final class EntryFlowPrompts {

    private EntryFlowPrompts() {
    }

    static final String SYSTEM_PROMPT = EntryPatrolPrompts.SYSTEM_PROMPT
            + "\n## 流程粒度补充（本单元是业务流而非单入口）\n"
            + "给定一组可能关联的操作，先核实它们是否操作同一实体或有据的关联资源，不根据 URL 名称推断业务关系。"
            + "1. 核查实际状态来源、条件、写入、影响行数及失败路径；业务政策不明时列为信息缺口。\n"
            + "2. 核查读、判断、写与外部副作用的实际顺序、事务隔离、锁作用域和幂等绑定；标记出现不代表约束成立。\n"
            + "3. 核查金额、数量及字段的来源、对象和租户绑定、累计量与适用范围；不按客户端/服务端来源直接裁决。\n"
            + "每项结论引用真实实现及适用规范；入口附近未观察到某模式，不等于整个执行路径不存在控制。";

    /** FLOW 单元用户 prompt：步骤清单 + 确定性信号 + 预注入步骤源码。 */
    static String buildFlowUserPrompt(EntryFlowExtractor.FlowUnit flow, String stepsSource) {
        StringBuilder sb = new StringBuilder();
        sb.append("【待审业务流（流程粒度审计单元）】\n");
        sb.append("资源: ").append(flow.resource).append(" | 步骤数: ").append(flow.steps.size()).append("\n");
        sb.append("关联状态: ").append(flow.relationship).append("；以下顺序不是业务执行顺序。\n");
        sb.append("【关联入口清单】\n");
        int index = 1;
        for (EntryFlowExtractor.FlowStep step : flow.steps) {
            sb.append(index++).append(". ")
                    .append(step.entry.getHttpMethod() != null ? step.entry.getHttpMethod() : "?").append(' ')
                    .append(step.entry.getRoute() != null ? step.entry.getRoute() : "(无路由)")
                    .append(" → ").append(step.entry.getClassName()).append('#').append(step.entry.getMethodName())
                    .append("（").append(step.entry.getFilePath()).append("）\n");
        }
        sb.append("【有界词法观察（不是已解析调用关系、业务政策或漏洞结论）】\n");
        for (EntryFlowExtractor.FlowStep step : flow.steps) {
            sb.append(step.entry.getMethodName()).append(" extent=").append(step.extent)
                    .append(" resolution=").append(step.sourceResolution).append('\n');
            for (EntryFlowExtractor.FlowFact fact : step.facts) {
                sb.append(fact.kind).append(' ').append(fact.file).append(':').append(fact.line)
                        .append(' ').append(fact.text).append('\n');
            }
            sb.append("未解析项: ").append(step.debts).append('\n');
        }
        sb.append("流程未解析项: ").append(flow.debts).append('\n');
        sb.append("\n【步骤源码（预注入；入口文件只是起点，前置校验可能在 Service 层）】\n")
                .append(stepsSource != null ? stepsSource : "（源码不可得——按证据不足处理）").append("\n");
        sb.append("\n任务：按系统提示独立核查资源关系、状态、数值、并发与副作用约束，"
                + "需要更多材料时通过 discover_source/grep_source/read_source_file 获取实现，"
                + "通过 search_security_config 获取注册事实，然后仅输出 JSON 结论与未闭合范围。");
        return sb.toString();
    }
}
