SELECT * FROM  ${tableName}
<#if queryCondition ?? && (queryCondition ?size gt 0)>
WHERE 1=1
<#list queryCondition as query>
AND   ${query.field} = '${query.fieldValue}'
</#list>
</#if>

