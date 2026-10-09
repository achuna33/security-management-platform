package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

import lombok.Builder;
import lombok.Value;

/**
 * 对话项目上下文构建请求（{@link ProjectContextProvider#build} 入参）。
 * <p>
 * projectId 为数据锚点；message 仅供 Provider 参考（如按消息细化裁剪），不参与数据域路由——
 * 路由由技能清单 chatContext 声明决定。sessionId 仅日志上下文。
 */
@Value
@Builder
public class ProjectContextRequest {

    Long projectId;

    Long sessionId;

    String message;
}
