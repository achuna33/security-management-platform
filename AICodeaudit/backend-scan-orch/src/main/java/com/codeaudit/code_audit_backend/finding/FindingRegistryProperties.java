package com.codeaudit.code_audit_backend.finding;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Data
@Component
@ConfigurationProperties(prefix = "finding")
public class FindingRegistryProperties {

    /** 是否启用项目级漏洞台账 */
    private boolean registryEnabled = true;

    /** 扫描落库后是否执行 merge */
    private boolean mergeOnPersist = true;

    /** 已修复项再现时是否自动重新打开 */
    private boolean regressionReopenOnFixed = true;

    /** 误报项再现时是否重新打开（默认保持误报） */
    private boolean regressionReopenFalsePositive = false;

    /** 本次扫描未出现的 open/confirmed 项是否自动标记为疑似已修复 */
    private boolean autoCloseEnabled = true;

    /** 启动时是否回填历史数据 */
    private boolean backfillOnStartup = false;

    /** 自动关闭是否需人工复核（true=标记 pending_code_fixed） */
    private boolean autoCloseReviewRequired = true;

    /** 连续多少次同范围完整扫描未命中后才允许自动确认为 fixed；0 表示永远只进入疑似已修复 */
    private int autoVerifyFixedAfterAbsentScans = 0;

    /**
     * 缺席推断前的可比性守卫（TODO-235）：本次必须是所在分支、引擎族内最新的正式扫描，
     * 扫描范围指纹与上一个可比任务一致，制品与上一个任务不同。
     * 关闭 = 回到只看引擎、分支、结果完整性的口径。
     */
    private boolean lifecycleGuardsEnabled = true;

    /**
     * 缺席且证据强（落点文件已删除、依赖包已移除）时直接确认为 fixed，不进人工复核；
     * 其余证据仍按 autoCloseReviewRequired / autoVerifyFixedAfterAbsentScans 处理。
     */
    private boolean autoVerifyStrongEvidence = true;

    /** AI 审计完成后是否自动应用建议状态 */
    private boolean aiAutoApplySuggestion = false;

    /** AI 建议映射规则文件 */
    private String aiSuggestionMapping = "finding-ai-mapping.json";

    /** SLA 逾期扫描 cron */
    private String slaScanCron = "0 0 8 * * ?";

    /**
     * 风险接受默认天数（结果体验重做 §8.1 Q4）：随 ops-metrics 的 policy 下发给前端做到期日默认值。
     * 后端不据此替用户写到期时间——到期时间只存用户提交的值；未填到期时间的风险接受永不到期。
     */
    private int riskAcceptanceDefaultDays = 90;

    /** 风险接受到期重开的 cron（每天一次，凌晨低谷；置 "-" 可停用，见 FindingRiskAcceptanceExpiryScheduler） */
    private String riskAcceptanceExpireCron = "0 30 3 * * ?";

    /**
     * 处置写接口的服务端权限校验（状态/指派/评论/批量/采纳建议/复核/不认同/复测、删除快照行）：
     * 要求 ROLE_SUPER_ADMIN 或对应 perm: 权限。关 = 回到只要求登录的旧行为（应急回退用）。
     * 读接口（列表、详情、流水、评论列表）不受影响，登录即可读。
     */
    private boolean serverAuthorizationEnabled = true;
}
