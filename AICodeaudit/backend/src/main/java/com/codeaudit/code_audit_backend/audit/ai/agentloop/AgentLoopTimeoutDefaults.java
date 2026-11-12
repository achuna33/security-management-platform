package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;

/**
 * Agent 循环墙钟护栏默认值注入（Provider 流挂起防护）。
 *
 * <p>AgentGraphRunner 由编排器手工构造（非 Spring Bean），轮次帽在
 * SkillEngineStreamingTurnRunner（消费 SkillEngineInvoker 的
 * ai.audit.agent-turn-timeout-seconds）；本组件只在启动时把
 * ai.audit.agent-run-timeout-seconds 注入 AgentGraphRunner 的静态默认，
 * 使所有手工构造点零改动获得整 run 墙钟预算。</p>
 */
@Slf4j
@Component
public class AgentLoopTimeoutDefaults {

    /** 整 run 墙钟预算（秒；0=禁用）。默认 30 分钟 = 单轮帽 300s × 审计轮上限的量级收敛。 */
    @Value("${ai.audit.agent-run-timeout-seconds:1800}")
    private int agentRunTimeoutSeconds;

    @PostConstruct
    void applyDefaults() {
        long millis = Math.max(0, agentRunTimeoutSeconds) * 1000L;
        AgentGraphRunner.setDefaultRunTimeoutMs(millis);
        log.info("Agent 循环墙钟护栏：run 预算 {}s（0=禁用）；单轮帽由 SkillEngineInvoker 配置",
                agentRunTimeoutSeconds);
    }
}
