package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.GraphTools;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.SupplementMethodsTool;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * S4/TODO-072 深接线：审计 Agent 工具箱装配——统一 AgentToolbox（S9 Phase A）注册
 * 既有 AgentTool（supplement_methods 进程内补码，AgentToolAdapter 包装）与 ∪ 图工具
 * （expand_frontier / query_callers），一份实现双宿主（NativeAgentRuntime 与
 * PiAgentLoop 共用）。图设施缺席时图工具不注册（S9 Phase B 接入运行时后可改为
 * 注册但执行期返回引导语）。
 */
@Configuration
public class AuditAgentToolboxConfig {

    @Bean
    public AgentToolbox auditAgentToolbox(
            SupplementMethodService supplementMethodService,
            @Autowired(required = false) CallGraphAdjacency graphAdjacency) {
        AgentToolbox toolbox = new AgentToolbox();
        toolbox.register(AgentToolAdapter.fromAgentTool(
                new SupplementMethodsTool(supplementMethodService)));
        if (graphAdjacency != null) {
            toolbox.register(GraphTools.expandFrontierTool(graphAdjacency));
            toolbox.register(GraphTools.queryCallersTool(graphAdjacency));
        }
        return toolbox;
    }
}
