SELECT jril.* FROM jimu_report_icon_lib jril where 1 = 1
    <#if ( jimuReportIconLib.name )?? && jimuReportIconLib.name ?length gt 0>
        /* 名称 */
        and jril.name = :jimuReportIconLib.name
    </#if>
    <#if ( jimuReportIconLib.type )?? && jimuReportIconLib.type ?length gt 0>
        /* 名称 */
        and jril.type = :jimuReportIconLib.type
    </#if>
order by create_time desc