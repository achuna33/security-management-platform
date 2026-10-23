select * from onl_drag_dataset_head oddh WHERE oddh.parent_id IS NULL
   <#if ( onlDragDatasetHead.tenantId )?? && onlDragDatasetHead.tenantId ?length gt 0>
        /* 租户ID */
        and oddh.tenant_id = :onlDragDatasetHead.tenantId
    </#if>
   <#if ( onlDragDatasetHead.createBy )?? && onlDragDatasetHead.createBy ?length gt 0>
        /* createBy */
        and oddh.CREATE_BY = :onlDragDatasetHead.createBy
   </#if>
ORDER BY create_time desc