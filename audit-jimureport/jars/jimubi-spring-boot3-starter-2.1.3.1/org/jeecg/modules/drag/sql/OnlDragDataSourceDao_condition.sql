        <#if ( onlDragDataSource.id )?? && onlDragDataSource.id ?length gt 0>
		    /* 主键 */
			and jrds.ID = :onlDragDataSource.id
		</#if>
		<#if ( onlDragDataSource.name )?? && onlDragDataSource.name ?length gt 0>
		    /* 数据源名称 */
			and jrds.name LIKE :onlDragDataSource.name
		</#if>
		<#if ( onlDragDataSource.createBy )?? && onlDragDataSource.createBy ?length gt 0>
		    /* 创建人登录名称 */
			and jrds.CREATE_BY = :onlDragDataSource.createBy
		</#if>
	    <#if ( onlDragDataSource.createTime )??>
		    /* 创建日期 */
			and jrds.CREATE_TIME = :onlDragDataSource.createTime
		</#if>
		<#if ( onlDragDataSource.updateBy )?? && onlDragDataSource.updateBy ?length gt 0>
		    /* 更新人登录名称 */
			and jrds.UPDATE_BY = :onlDragDataSource.updateBy
		</#if>
	    <#if ( onlDragDataSource.updateTime )??>
		    /* 更新日期 */
			and jrds.UPDATE_TIME = :onlDragDataSource.updateTime
		</#if>
	    <#if ( onlDragDataSource.tenantId )??>
		    /* 租户id */
			and jrds.TENANT_ID = :onlDragDataSource.tenantId
		</#if>
