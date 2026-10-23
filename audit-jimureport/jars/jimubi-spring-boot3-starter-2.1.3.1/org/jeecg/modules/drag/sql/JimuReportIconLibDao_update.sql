UPDATE jimu_report_icon_lib
SET
    <#if ( jimuReportIconLib.name )?? && jimuReportIconLib.name ?length gt 0>
        /* 名称 */
         name = :jimuReportIconLib.name,
    </#if>
    <#if ( jimuReportIconLib.type )?? && jimuReportIconLib.type ?length gt 0>
        /* 类型 */
         type = :jimuReportIconLib.type,
    </#if>
    <#if ( jimuReportIconLib.imageUrl )?? && jimuReportIconLib.imageUrl ?length gt 0>
        /* 图片地址 */
        IMAGE_URL = :jimuReportIconLib.imageUrl,
    </#if>
    <#if ( jimuReportIconLib.updateBy )?? && jimuReportIconLib.updateBy ?length gt 0>
        /* 修改人 */
         UPDATE_BY = :jimuReportIconLib.updateBy,
    </#if>
    <#if ( jimuReportIconLib.updateTime )??>
        /* 修改时间 */
         UPDATE_TIME = :jimuReportIconLib.updateTime,
    </#if>
    <#if ( jimuReportIconLib.tenantId )?? && jimuReportIconLib.tenantId ?length gt 0>
        /* 租户标识 */
         TENANT_ID = :jimuReportIconLib.tenantId,
    </#if>
WHERE id = :jimuReportIconLib.id