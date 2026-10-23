        <#if ( onlDragComp.id )?? && onlDragComp.id ?length gt 0>
		    /* 主键 */
			and odc.ID = :onlDragComp.id
		</#if>
		<#if ( onlDragComp.parentId )?? && onlDragComp.parentId ?length gt 0>
		    /* parentId */
			and odc.PARENT_ID = :onlDragComp.parentId
		</#if>
		<#if ( onlDragComp.compName )?? && onlDragComp.compName ?length gt 0>
		    /* 组件名称 */
			and odc.COMP_NAME = :onlDragComp.compName
		</#if>
		<#if ( onlDragComp.compType )?? && onlDragComp.compType ?length gt 0>
		    /* compType */
			and odc.COMP_TYPE = :onlDragComp.compType
		</#if>
		<#if ( onlDragComp.icon )?? && onlDragComp.icon ?length gt 0>
		    /* 图标 */
			and odc.ICON = :onlDragComp.icon
		</#if>
		<#if ( onlDragComp.orderNum )?? && onlDragComp.orderNum ?length gt 0>
		    /* 排序 */
			and odc.ORDER_NUM = :onlDragComp.orderNum
		</#if>
		<#if ( onlDragComp.typeId )?? && onlDragComp.typeId ?length gt 0>
		    /* 组件类型 */
			and odc.TYPE_ID = :onlDragComp.typeId
		</#if>
		<#if ( onlDragComp.compConfig )?? && onlDragComp.compConfig ?length gt 0>
		    /* 组件配置 */
			and odc.COMP_CONFIG = :onlDragComp.compConfig
		</#if>
		<#if ( onlDragComp.status )?? && onlDragComp.status ?length gt 0>
		    /* 状态 */
			and odc.STATUS = :onlDragComp.status
		</#if>
		<#if ( onlDragComp.createBy )?? && onlDragComp.createBy ?length gt 0>
		    /* 创建人登录名称 */
			and odc.CREATE_BY = :onlDragComp.createBy
		</#if>
	    <#if ( onlDragComp.createTime )??>
		    /* 创建日期 */
			and odc.CREATE_TIME = :onlDragComp.createTime
		</#if>
		<#if ( onlDragComp.updateBy )?? && onlDragComp.updateBy ?length gt 0>
		    /* 更新人登录名称 */
			and odc.UPDATE_BY = :onlDragComp.updateBy
		</#if>
	    <#if ( onlDragComp.updateTime )??>
		    /* 更新日期 */
			and odc.UPDATE_TIME = :onlDragComp.updateTime
		</#if>
