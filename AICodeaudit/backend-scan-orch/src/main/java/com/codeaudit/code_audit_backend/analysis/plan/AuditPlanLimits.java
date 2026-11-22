package com.codeaudit.code_audit_backend.analysis.plan;

/**
 * v2 计划容量上限（方案 §12）。此前 5000 内联于三处（SNAPSHOT_UNIT_LIMIT、FLOW_PLAN_UNIT_LIMIT、
 * INVALID_V2_PLAN），现收敛为命名常量；修改上限必须同步评估授权操作单元的扩容影响。
 */
public final class AuditPlanLimits {
    /** 单个 v2 计划的单元总数上限。 */
    public static final int MAX_V2_PLAN_UNITS = 5000;

    /** 每入口首批展开的授权操作单元数上限；被压缩操作必须计入操作清单未处理数。 */
    public static final int MAX_AUTHZ_OPERATIONS_PER_ENTRY = 32;

    /** 每入口操作帽可选档位（超限处置选项 2）。 */
    public static final int[] AUTHZ_OPERATION_CAP_CHOICES = {32, 16, 8};

    private AuditPlanLimits() { }
}
