SELECT odp.id, odp.name, odp.path, odp.background_color, odp.background_image, odp.design_type, odp.theme, odp.style, odp.cover_url, odp.protection_code, odp.type,
       odp.iz_template, odp.create_by, odp.create_time, odp.update_by, odp.update_time, odp.low_app_id, odp.tenant_id, odp.update_count, odp.visits_num
FROM onl_drag_page odp LEFT JOIN jimu_report_category jrc ON odp.type = jrc.id
WHERE jrc.del_flag = 0
   <#include "OnlDragPageDao_condition.sql">
    /* 如果分类ID不存在，就证明查询的是最顶级的文件夹*/
    <#if ( onlDragPage.type )?? == false>
      /* 需要额外把分类ID=0 的数据查出来 */
        or (
           odp.type = '0'
         <#if ( onlDragPage.name )?? && onlDragPage.name ?length gt 0>
		    /* 界面名称 */
			and odp.NAME LIKE :onlDragPage.name
		 </#if>
         <#if ( onlDragPage.tenantId )?? && onlDragPage.tenantId ?length gt 0>
		    /* 租户ID */
			and odp.tenant_id = :onlDragPage.tenantId
	     </#if>
		 <#if ( onlDragPage.createBy )?? && onlDragPage.createBy ?length gt 0>
		    /* 创建人登录名称 */
			and odp.CREATE_BY = :onlDragPage.createBy
		 </#if>
		 <#if ( onlDragPage.style )?? && onlDragPage.style ?length gt 0>
		    /* 页面类型 */
			and odp.STYLE = :onlDragPage.style
		 </#if>
		 <#if ( onlDragPage.delFlag ) ?exists>
		    /* 删除状态 */
			and odp.del_flag = :onlDragPage.delFlag
		 </#if>
		 <#if ( onlDragPage.izTemplate )?? && onlDragPage.izTemplate ?length gt 0>
		    /* 是否模板 */
			and odp.iz_template = :onlDragPage.izTemplate
		 </#if>
		 <#if ( onlDragPage.designType )?? && onlDragPage.designType ?length gt 0>
		    /* 仪表盘设计类型PC:100 APP:30 */
			and odp.design_type= :onlDragPage.designType
		</#if>
        )
    </#if>
ORDER BY odp.create_time desc