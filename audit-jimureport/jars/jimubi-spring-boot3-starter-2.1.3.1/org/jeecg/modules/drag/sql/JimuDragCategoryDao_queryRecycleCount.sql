SELECT total FROM (
          SELECT count( jrc.ID ) as total
          FROM jimu_report_category jrc
          WHERE jrc.DEL_FLAG = 1 AND jrc.SOURCE_TYPE = :onlDragRecycleVo.sourceType
           <#if (onlDragRecycleVo.name)?? && onlDragRecycleVo.name?length gt 0>
           /* 名称 */
           and jrc.NAME like :onlDragRecycleVo.name
           </#if>
      ) jrc
UNION ALL
SELECT  total
FROM (
         SELECT
             count( odp.ID )  as total
         FROM
             onl_drag_page odp
         WHERE odp.DEL_FLAG = 1
         <#if ( onlDragRecycleVo.name )?? && onlDragRecycleVo.name?length gt 0>
          /* 名称 */
          and odp.NAME like :onlDragRecycleVo.name
          </#if>
          <#if ( onlDragRecycleVo.createBy )?? && onlDragRecycleVo.createBy?length gt 0>
          /* 创建人 */
          and odp.CREATE_BY = :onlDragRecycleVo.createBy
          </#if>
          <#if ( onlDragRecycleVo.tenantId )?? && onlDragRecycleVo.tenantId?length gt 0>
          /* 租户标识 */
           and odp.tenant_id = :onlDragRecycleVo.tenantId
          </#if>
          <#if ( onlDragRecycleVo.style )?? && onlDragRecycleVo.style ?length gt 0>
            /* 页面类型 */
           and odp.STYLE = :onlDragRecycleVo.style
          </#if>
          <#if ( onlDragRecycleVo.izTemplate )?? && onlDragRecycleVo.izTemplate ?length gt 0>
           /* 是否模板 */
           and odp.iz_template = :onlDragRecycleVo.izTemplate
          </#if>
  ) odp
