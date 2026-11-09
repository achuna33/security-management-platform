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
            + "你面对的是同一业务资源的一组状态迁移操作（创建→支付→发货→关闭等）。"
            + "判定主轴除控制存在性外，聚焦三类流程缺陷：\n"
            + "1. 跳步：状态迁移无前置状态校验——setStatus(X) 之前没有对该资源当前状态的读取/比对，"
            + "意味着任意状态可直达 X（如未支付直接发货）。\n"
            + "2. 非原子：同方法内「读状态-判条件-写状态」且无锁原语/版本号/事务保护——"
            + "并发下 check 与 update 存在竞态窗口（如余额检查与扣减分离）。\n"
            + "3. 客户端信任：金额/数量/步骤标识等安全值取自请求参数而非服务端派生"
            + "（决策树 safe 模式②④仍是正确实现的自检清单）。\n"
            + "服务端给出的是确定性信号（排序提示，非结论）——你必须读到步骤源码后独立裁决："
            + "信号成立的每一步都要引用代码行；步骤间的前置校验可能在 Service 层（入口文件只是起点）。";

    /** FLOW 单元用户 prompt：步骤清单 + 确定性信号 + 预注入步骤源码。 */
    static String buildFlowUserPrompt(EntryFlowExtractor.FlowUnit flow, String stepsSource) {
        StringBuilder sb = new StringBuilder();
        sb.append("【待审业务流（流程粒度审计单元）】\n");
        sb.append("资源: ").append(flow.resource).append(" | 步骤数: ").append(flow.steps.size()).append("\n");
        sb.append("【步骤清单（写操作入口）】\n");
        int index = 1;
        for (EntryFlowExtractor.FlowStep step : flow.steps) {
            sb.append(index++).append(". ")
                    .append(step.entry.getHttpMethod() != null ? step.entry.getHttpMethod() : "?").append(' ')
                    .append(step.entry.getRoute() != null ? step.entry.getRoute() : "(无路由)")
                    .append(" → ").append(step.entry.getClassName()).append('#').append(step.entry.getMethodName())
                    .append("（").append(step.entry.getFilePath()).append("）\n");
        }
        sb.append("【服务端确定性信号（排序提示，非结论）】\n");
        boolean anySignal = false;
        for (int i = 0; i < flow.steps.size(); i++) {
            EntryFlowExtractor.FlowStep step = flow.steps.get(i);
            if (step.transitionExpr == null) {
                continue;
            }
            anySignal = true;
            sb.append("步骤 ").append(i + 1).append(' ').append(step.entry.getMethodName())
                    .append(": 迁移 ").append(step.transitionExpr)
                    .append(" | 前置状态校验=").append(step.hasPrecheck ? "有" : "无（跳步候选）")
                    .append(step.nonAtomic ? " | 读-判-写无锁原语（非原子候选）" : "")
                    .append('\n');
        }
        if (!anySignal) {
            sb.append("（无显式信号——按步骤源码自行追状态校验与并发保护）\n");
        }
        sb.append("\n【步骤源码（预注入；入口文件只是起点，前置校验可能在 Service 层）】\n")
                .append(stepsSource != null ? stepsSource : "（源码不可得——按证据不足处理）").append("\n");
        sb.append("\n任务：按系统提示对该业务流做流程粒度论证——跳步/非原子/客户端信任三类，"
                + "需要 Service 层或更多文件时调用 read_source_file，需要安全配置证据时调用 "
                + "search_security_config，然后仅输出 JSON 结论（vuln_category 取 BUSINESS_LOGIC"
                + " 或实际类目）。");
        return sb.toString();
    }
}
