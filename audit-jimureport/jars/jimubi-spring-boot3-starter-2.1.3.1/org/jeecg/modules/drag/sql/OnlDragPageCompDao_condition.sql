		<#if ( onlDragPageComp.id )?? && onlDragPageComp.id ?length gt 0>
		    /* 主键 */
			and odpc.ID = :onlDragPageComp.id
		</#if>
		<#if ( onlDragPageComp.parentId )?? && onlDragPageComp.parentId ?length gt 0>
		    /* 父组件ID */
			and odpc.PARENT_ID = :onlDragPageComp.parentId
		</#if>
		<#if ( onlDragPageComp.pageId )?? && onlDragPageComp.pageId ?length gt 0>
		    /* 界面ID */
			and odpc.PAGE_ID = :onlDragPageComp.pageId
		</#if>
		<#if ( onlDragPageComp.compId )?? && onlDragPageComp.compId ?length gt 0>
		    /* 组件库ID */
			and odpc.COMP_ID = :onlDragPageComp.compId
		</#if>
		<#if ( onlDragPageComp.component )?? && onlDragPageComp.component ?length gt 0>
		    /* 组件名称 */
			and odpc.COMPONENT = :onlDragPageComp.component
		</#if>
		<#if ( onlDragPageComp.config )?? && onlDragPageComp.config ?length gt 0>
		    /* 组件配置 */
			and odpc.CONFIG = :onlDragPageComp.config
		</#if>
		<#if ( onlDragPageComp.createBy )?? && onlDragPageComp.createBy ?length gt 0>
		    /* 创建人登录名称 */
			and odpc.CREATE_BY = :onlDragPageComp.createBy
		</#if>
	    <#if ( onlDragPageComp.createTime )??>
		    /* 创建日期 */
			and odpc.CREATE_TIME = :onlDragPageComp.createTime
		</#if>
		<#if ( onlDragPageComp.updateBy )?? && onlDragPageComp.updateBy ?length gt 0>
		    /* 更新人登录名称 */
			and odpc.UPDATE_BY = :onlDragPageComp.updateBy
		</#if>
	    <#if ( onlDragPageComp.updateTime )??>
		    /* 更新日期 */
			and odpc.UPDATE_TIME = :onlDragPageComp.updateTime
		</#if>