SELECT * FROM onl_drag_comp odc where
    /* 状态 */
    odc.status = :status
 <#if comp_type_list?? && (comp_type_list?size > 0)>
   and odc.comp_type NOT IN(
    <#list comp_type_list as comp_type>
     '${comp_type}'
      <#if comp_type_has_next>
       ,
      </#if>
    </#list>
    )
 </#if>
ORDER BY order_num ASC
