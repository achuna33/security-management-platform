SELECT
    <#if queryFields.assistValue ?? && (queryFields.assistValue ?size gt 0)>
        <#list queryFields.assistValue as field>
        <#if field_has_next>
    ${field.formula}(${field.statisticaField}) ${field.alias},
        <#else>
    ${field.formula}(${field.statisticaField}) ${field.alias},
    ${field.formula}(${field.statisticaField}) as value
        <#if (queryFields.nameField ?? && queryFields.nameField ?length gt 0)>
        ,
        </#if>
        </#if>
        </#list>
        </#if>
        <#if queryFields.assistType ?? && queryFields.assistType ?length gt 0>
    ${queryFields.assistType},
        </#if>
        <#if queryFields.nameField ?? && queryFields.nameField ?length gt 0>
    ${queryFields.nameField},
        </#if>
    "1" as yAxisIndex
FROM
    ${tableName}
        <#if timeCondition ?? && (timeCondition ?size gt 0)>
WHERE
    ${timeCondition.timeField} between '${timeCondition.timeBegin}' and '${(timeCondition.timeEnd)}'
    </#if>

    <#include "OnlDragDataSourceDao_selectCondition.sql">

    <#if (queryFields.assistType ?? && queryFields.assistType ?length gt 0) || (queryFields.nameField ?? && queryFields.nameField ?length gt 0)>
GROUP BY
        </#if>
        <#if queryFields.assistType ?? && queryFields.assistType ?length gt 0>
    ${queryFields.assistType},
        </#if>
        <#if queryFields.nameField ?? && queryFields.nameField ?length gt 0>
    ${queryFields.nameField}
        </#if>
        <#if queryFields.sorts ?? && queryFields.sorts.type ?? && queryFields.sorts.type ?length gt 0>
ORDER BY
    ${queryFields.sorts.field} ${queryFields.sorts.type}
</#if>



