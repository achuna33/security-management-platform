package com.codeaudit.code_audit_backend.audit.ai.skill;

import lombok.Data;

/**
 * 技能自带的可执行脚本声明（当前支持 Python）。
 * <p>
 * 契约：脚本从 stdin 读取 JSON 上下文，向 stdout 输出单行/多行 JSON 结果
 * {@code {"status":"success","hints":["..."],"data":{...}}}，失败时 {@code {"status":"failed","message":"..."}}。
 * 执行方式：{@code python3 -I <entry>}（隔离模式），超时强杀，输出截断，审计链路失败开放。
 */
@Data
public class SkillScriptDecl {

    public static final String HOOK_MANUAL = "manual";
    public static final String HOOK_PRE_AUDIT = "pre_audit";
    /** 对话钩子：技能命中聊天消息关键词后自动执行，stdin 收对话上下文（无缺陷字段）。 */
    public static final String HOOK_CHAT = "chat";

    /** 脚本名（技能内唯一） */
    private String name;

    /** 相对技能包根目录的入口文件路径（禁止绝对路径与 ..） */
    private String entry;

    /** 用途说明 */
    private String description = "";

    /** 脚本语言（预留，当前仅 python） */
    private String language = "python";

    /** 执行超时秒数；缺省/非法时用运行时默认（钳制上限 300） */
    private int timeoutSeconds = 0;

    /**
     * 触发钩子：
     * manual（缺省）仅控制台/接口手动运行；
     * pre_audit 在命中该技能的缺陷审计首轮 prompt 组装前自动执行，hints/data 注入技能段；
     * chat 在技能命中对话消息关键词后自动执行（stdin 收对话上下文，无缺陷字段）。
     */
    private String hook = HOOK_MANUAL;

    /** 执行形态：stdio（缺省，平台 JSON 契约）/ cli（argv 命令行风格，SKILL.md 自动转换生成）。 */
    public static final String RUN_MODE_STDIO = "stdio";
    public static final String RUN_MODE_CLI = "cli";

    private String runMode = RUN_MODE_STDIO;

    /**
     * cli 模式 argv 模板：{@code {key}} 占位引用 stdin 上下文键（如 {@code {projectSourcePath}}），
     * 占位符无法解析时整个脚本拒绝执行（避免脚本扫描错误目录）。stdio 模式忽略。
     */
    private java.util.List<String> args = new java.util.ArrayList<>();

    /**
     * cli 模式 stdout 处理：text（缺省，整体包装为单条 hint）/ json（解析为 data 对象）。
     * 两种模式均要求退出码 0，失败信息取自 stderr。
     */
    public static final String OUTPUT_TEXT = "text";
    public static final String OUTPUT_JSON = "json";

    private String output = OUTPUT_TEXT;

    /** cli+text 模式单条 hint 截断字符数；缺省/非法时用运行时默认。 */
    private int hintsMaxChars = 0;

    public boolean isCliMode() {
        return RUN_MODE_CLI.equalsIgnoreCase(runMode == null ? "" : runMode.trim());
    }

    public boolean isJsonOutput() {
        return OUTPUT_JSON.equalsIgnoreCase(output == null ? "" : output.trim());
    }

    public boolean isPreAuditHook() {
        return HOOK_PRE_AUDIT.equalsIgnoreCase(hook == null ? "" : hook.trim());
    }

    public boolean isChatHook() {
        return HOOK_CHAT.equalsIgnoreCase(hook == null ? "" : hook.trim());
    }
}
