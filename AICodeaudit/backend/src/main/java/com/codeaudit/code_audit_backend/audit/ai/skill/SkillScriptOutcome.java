package com.codeaudit.code_audit_backend.audit.ai.skill;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 技能脚本执行结果（stdout JSON 契约的解析产物）。
 * status=success 时 hints/dataJson 才有意义；失败信息统一在 message。
 */
@Data
public class SkillScriptOutcome {

    public static final String STATUS_SUCCESS = "success";
    public static final String STATUS_FAILED = "failed";

    private String status = STATUS_FAILED;
    private List<String> hints = new ArrayList<>();
    /** data 字段的紧凑 JSON（截断保护），用于注入提示词或回显 */
    private String dataJson;
    /** data.export 的紧凑 JSON（独立配额，不截断），供消息级完整产物下载 */
    private String exportJson;
    /** data.ingest 的紧凑 JSON（独立配额，不截断），组件扫描快照回传（组件清单+漏洞明细）落库组件风险用 */
    private String ingestJson;
    private String message = "";
    private Integer exitCode;
    private long durationMs;
    private boolean timedOut;
    /** stderr 预览（排障用，截断） */
    private String stderrPreview = "";

    public boolean isSuccess() {
        return STATUS_SUCCESS.equals(status);
    }
}
