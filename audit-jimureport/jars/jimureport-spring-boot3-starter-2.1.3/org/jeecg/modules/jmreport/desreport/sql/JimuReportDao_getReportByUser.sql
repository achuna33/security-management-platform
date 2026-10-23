select id, name, submit_form from jimu_report
where 
<#if username?? && username ?length gt 0 >
    create_by=:username and
</#if>
<#if tenantId?? && tenantId ?length gt 0 >
    tenant_id=:tenantId and
</#if>
    id!=:reportId and del_flag=0
order by create_time desc