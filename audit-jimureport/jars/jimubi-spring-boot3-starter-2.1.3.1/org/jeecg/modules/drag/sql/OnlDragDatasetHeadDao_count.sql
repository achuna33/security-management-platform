SELECT count(*) FROM onl_drag_dataset_head oddh where 1=1
<#if ( onlDragDatasetHead.name )?? && onlDragDatasetHead.name ?length gt 0>
    /* 名称 */
    and oddh.name = :onlDragDatasetHead.name
</#if>
<#if ( onlDragDatasetHead.id )?? && onlDragDatasetHead.id ?length gt 0 && isUpdate>
    /* 是否编辑 */
    and oddh.id != :onlDragDatasetHead.id
</#if>
<#if (isGroup)>
    /* 是否分组 */
    and (oddh.parent_id IS NULL OR parent_id = '')
</#if>