package com.codeaudit.code_audit_backend.component;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Data
@Component
@ConfigurationProperties(prefix = "sbom")
public class SbomProperties {

    /** 是否启用系统级 SBOM 资产台账。 */
    private boolean enabled = true;

    /** 审计任务成功后是否自动发布 SBOM。 */
    private boolean publishOnScanSuccess = true;

    /** 启动时补偿每个项目最新的有效组件快照。 */
    private boolean backfillOnStartup = true;

    /**
     * 组件风险搜索时，对「最新版本无 SCA 组件数据但制品仍在」的系统执行按需补扫的最大数量。
     * <p>
     * 指定 systemId 过滤时会强制覆盖该系统；全部系统搜索时只在
     * searchBackfillAllSystemsEnabled=true 后才允许制品解析补扫。
     */
    private int searchBackfillMaxSystems = 50;

    /** 全部系统搜索时是否允许同步解析制品补齐 SBOM。 */
    private boolean searchBackfillAllSystemsEnabled = false;

    /** 组件涉及系统查询单次最多返回的明细行数。 */
    private int searchResultMaxRows = 1000;

    /** 组件涉及系统导出单次最多导出的明细行数。 */
    private int searchExportMaxRows = 10000;
}
