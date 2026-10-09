package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

/**
 * 对话项目数据上下文提供者 SPI：一个实现 = 一个可声明的数据域。
 * <p>
 * 技能清单通过 {@code chatContext: [<key>...]} 声明需要的域（需求侧），
 * 本接口的实现以 Spring Bean 注册（供给侧，Registry 自动收集）——
 * 与具体技能解耦：新增数据域 = 新增一个 Provider，无需改动技能体系与对话链路。
 * <p>
 * 契约：key 全局唯一（kebab-case）；build 必须自限成本（遍历/查询设上限）；
 * 无法产出时返回空-piece（isEmpty），异常自行捕获降级——聚合器按失败开放处理，
 * 任一数据域失败不影响其他域与对话主流程。
 */
public interface ProjectContextProvider {

    /** 数据域标识（kebab-case，技能清单 chatContext 引用）。 */
    String key();

    /** 用途说明（导入校验提示/管理端展示）。 */
    String description();

    /**
     * 构建数据域内容。projectId 一定非空；message 可空。
     */
    ProjectContextPiece build(ProjectContextRequest request);
}
