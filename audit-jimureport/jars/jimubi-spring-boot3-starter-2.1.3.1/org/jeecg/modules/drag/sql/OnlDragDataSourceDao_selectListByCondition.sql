SELECT
<#if queryFields.valueFields ?? && (queryFields.valueFields ?size gt 0)>
    <#list queryFields.valueFields as field>
      ${field.formula}(${field.statisticaField}) value,
      ${field.formula}(${field.statisticaField}) ${field.alias}
    </#list>
</#if>
<#if queryFields.nameField ?? && queryFields.nameField ?length gt 0>
      ,${queryFields.nameField} name
</#if>
FROM
      ${tableName}
<#if timeCondition ?? && (timeCondition?size gt 0)>
WHERE
    ${timeCondition.timeField} between '${timeCondition.timeBegin}' and '${(timeCondition.timeEnd)}'
</#if>

<#include "OnlDragDataSourceDao_selectCondition.sql">

<#if queryFields.nameField ?? && queryFields.nameField ?length gt 0>
GROUP BY
    ${queryFields.nameField}
</#if>
<#if queryFields.sorts ?? && queryFields.sorts.type ?? && queryFields.sorts.type ?length gt 0>
ORDER BY
    ${queryFields.sorts.field} ${queryFields.sorts.type}
</#if>
