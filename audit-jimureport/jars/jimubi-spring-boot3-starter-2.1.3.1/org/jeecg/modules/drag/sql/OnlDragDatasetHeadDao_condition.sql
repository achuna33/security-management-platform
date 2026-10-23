		<#if ( onlDragDatasetHead.id )?? && onlDragDatasetHead.id ?length gt 0>
		    /* id */
			and oddh.ID = :onlDragDatasetHead.id
		</#if>
		<#if ( onlDragDatasetHead.name )?? && onlDragDatasetHead.name ?length gt 0>
		    /* 名称 */
			and oddh.NAME LIKE :onlDragDatasetHead.name
		</#if>
		<#if ( onlDragDatasetHead.code )?? && onlDragDatasetHead.code ?length gt 0>
		    /* 编码 */
			and oddh.CODE = :onlDragDatasetHead.code
		</#if>
		<#if ( onlDragDatasetHead.dbSource )?? && onlDragDatasetHead.dbSource ?length gt 0>
		    /* 动态数据源 */
			and oddh.DB_SOURCE = :onlDragDatasetHead.dbSource
		</#if>
		<#if ( onlDragDatasetHead.querySql )?? && onlDragDatasetHead.querySql ?length gt 0>
		    /* 查询数据SQL */
			and oddh.QUERY_SQL = :onlDragDatasetHead.querySql
		</#if>
		<#if ( onlDragDatasetHead.content )?? && onlDragDatasetHead.content ?length gt 0>
		    /* 描述 */
			and oddh.CONTENT = :onlDragDatasetHead.content
		</#if>
		<#if ( onlDragDatasetHead.izAgent )?? && onlDragDatasetHead.izAgent ?length gt 0>
		    /* iz_agent */
			and oddh.IZ_AGENT = :onlDragDatasetHead.izAgent
		</#if>
		<#if ( onlDragDatasetHead.dataType )?? && onlDragDatasetHead.dataType ?length gt 0>
		    /* 数据类型 */
			and oddh.DATA_TYPE = :onlDragDatasetHead.dataType
		</#if>
		<#if ( onlDragDatasetHead.apiMethod )?? && onlDragDatasetHead.apiMethod ?length gt 0>
		    /* api方法：get/post */
			and oddh.API_METHOD = :onlDragDatasetHead.apiMethod
		</#if>
	    <#if ( onlDragDatasetHead.createTime )??>
		    /* createTime */
			and oddh.CREATE_TIME = :onlDragDatasetHead.createTime
		</#if>
        <#if ( onlDragDatasetHead.lowAppId )?? && onlDragDatasetHead.lowAppId ?length gt 0>
		    /* 应用ID */
			and oddh.low_app_id = :onlDragDatasetHead.lowAppId
		</#if>
		<#if ( onlDragDatasetHead.tenantId )?? && onlDragDatasetHead.tenantId ?length gt 0>
		    /* 租户ID */
			and oddh.tenant_id = :onlDragDatasetHead.tenantId
		</#if>
		<#if ( onlDragDatasetHead.createBy )?? && onlDragDatasetHead.createBy ?length gt 0>
		    /* createBy */
			and oddh.CREATE_BY = :onlDragDatasetHead.createBy
		</#if>
	    <#if ( onlDragDatasetHead.updateTime )??>
		    /* updateTime */
			and oddh.UPDATE_TIME = :onlDragDatasetHead.updateTime
		</#if>
		<#if ( onlDragDatasetHead.updateBy )?? && onlDragDatasetHead.updateBy ?length gt 0>
		    /* updateBy */
			and oddh.UPDATE_BY = :onlDragDatasetHead.updateBy
		</#if>
        <#if ( onlDragDatasetHead.parentId )?? && onlDragDatasetHead.parentId ?length gt 0>
		    /* 父id */
			and oddh.PARENT_ID = :onlDragDatasetHead.parentId
		<#else>
		    /* 父id */
		    /*------author：liusq-----date：2023/12/14----for：去掉AND parent_id != ''，兼容人大金仓的写法，防止数据查不出来 */
			and oddh.PARENT_ID is not null AND parent_id != ''
		</#if>
ORDER BY CREATE_TIME DESC