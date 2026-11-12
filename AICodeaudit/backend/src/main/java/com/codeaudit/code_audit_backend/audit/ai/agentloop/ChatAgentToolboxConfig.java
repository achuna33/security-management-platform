package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.ChatTools;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.VulnIntelSearchTools;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.RagSearchTool;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagRetriever;
import com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ChatContextAggregator;
import com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ProjectContextProviderRegistry;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * chat Agent 工具循环工具箱装配（ai.audit.chat-agent-loop 开关开启时挂载）。
 * <p>
 * 与审计工具箱（{@code auditAgentToolbox}）互不复用：chat 工具限定项目级只读检索，
 * 不注册依赖缺陷审计上下文的工具（supplement_methods/图工具）。工具实现无状态，
 * 运行期经 {@link AgentToolbox#scopedView} 挂每轮观测监听，避免共享 Bean 串扰。
 */
@Configuration
public class ChatAgentToolboxConfig {

    @Bean
    public AgentToolbox chatAgentToolbox(RagRetriever ragRetriever,
                                         ChatContextAggregator chatContextAggregator,
                                         ProjectContextProviderRegistry projectContextProviderRegistry,
                                         VulnerabilityRepository vulnerabilityRepository,
                                         VulnIntelQueryService vulnIntelQueryService) {
        AgentToolbox toolbox = new AgentToolbox();
        toolbox.register(AgentToolAdapter.fromAgentTool(new RagSearchTool(ragRetriever)));
        toolbox.register(ChatTools.projectContextTool(chatContextAggregator, projectContextProviderRegistry));
        toolbox.register(ChatTools.listFindingsTool(vulnerabilityRepository));
        toolbox.register(ChatTools.currentModelTool());
        // 本地漏洞情报检索（知识面补齐）：对话可直接查「该产品/版本已知 CVE」
        toolbox.register(VulnIntelSearchTools.searchVulnIntel(vulnIntelQueryService));
        return toolbox;
    }
}
