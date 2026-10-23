SELECT id FROM onl_drag_page odp WHERE odp.del_flag = :onlDragPage.delFlag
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
		<#if ( onlDragPage.type )?? && onlDragPage.type ?length gt 0>
		    /* 分类 */
			and odp.type = :onlDragPage.type
		</#if>
