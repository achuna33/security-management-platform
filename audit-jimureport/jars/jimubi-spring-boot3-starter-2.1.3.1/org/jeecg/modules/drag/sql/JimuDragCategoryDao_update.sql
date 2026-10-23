UPDATE jimu_report_category
SET
    <#if ( category.name )?? && category.name ?length gt 0>
        /* 名称 */
         name = :category.name,
    </#if>
    <#if ( category.parentId )?? && category.parentId ?length gt 0>
        /* 父级id */
         parent_id = :category.parentId,
    </#if>
    <#if ( category.izLeaf )?? && category.izLeaf ?length gt 0>
        /* 是否为叶子节点 */
         iz_leaf = :category.izLeaf,
    </#if>
    <#if ( category.updateBy )?? && category.updateBy ?length gt 0>
        /* 修改人 */
         UPDATE_BY = :category.updateBy,
    </#if>
    <#if ( category.updateTime )??>
        /* 修改时间 */
         UPDATE_TIME = :category.updateTime,
    </#if>
    <#if ( category.delFlag )?? && category.delFlag ?length gt 0>
        /* 删除标识0-正常,1-已删除 */
         DEL_FLAG = :category.delFlag,
    </#if>
    <#if ( category.tenantId )?? && category.tenantId ?length gt 0>
        /* 租户标识 */
         TENANT_ID = :category.tenantId,
    </#if>
    <#if ( category.sortNo )?? && category.sortNo ?length gt 0>
        /* 排序 */
        SORT_NO = :category.sortNo
    </#if>
WHERE id = :category.id