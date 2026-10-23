SELECT count(*) FROM onl_drag_comp odc where 1=1
<#if ( onlDragComp.id )?? && onlDragComp.id ?length gt 0 && isUpdate>
    /* 主键 */
    and odc.ID != :onlDragComp.id
</#if>
<#if ( onlDragComp.compName )?? && onlDragComp.compName ?length gt 0 && checkName>
    /* 名称 */
    and odc.comp_name = :onlDragComp.compName
</#if>
<#if ( onlDragComp.compType )?? && onlDragComp.compType ?length gt 0 && checkType>
    /* 类型 */
    and odc.comp_type = :onlDragComp.compType
</#if>