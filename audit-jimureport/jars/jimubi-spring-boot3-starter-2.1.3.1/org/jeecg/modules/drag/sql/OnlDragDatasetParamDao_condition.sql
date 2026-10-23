		<#if ( onlDragDatasetParam.id )?? && onlDragDatasetParam.id ?length gt 0>
		    /* id */
			and oddp.ID = :onlDragDatasetParam.id
		</#if>
		<#if ( onlDragDatasetParam.headId )?? && onlDragDatasetParam.headId ?length gt 0>
		    /* 动态报表ID */
			and oddp.HEAD_ID = :onlDragDatasetParam.headId
		</#if>
		<#if ( onlDragDatasetParam.paramName )?? && onlDragDatasetParam.paramName ?length gt 0>
		    /* 参数字段 */
			and oddp.PARAM_NAME = :onlDragDatasetParam.paramName
		</#if>
		<#if ( onlDragDatasetParam.paramTxt )?? && onlDragDatasetParam.paramTxt ?length gt 0>
		    /* 参数文本 */
			and oddp.PARAM_TXT = :onlDragDatasetParam.paramTxt
		</#if>
		<#if ( onlDragDatasetParam.paramValue )?? && onlDragDatasetParam.paramValue ?length gt 0>
		    /* 参数默认值 */
			and oddp.PARAM_VALUE = :onlDragDatasetParam.paramValue
		</#if>
		<#if ( onlDragDatasetParam.orderNum )?? && onlDragDatasetParam.orderNum ?length gt 0>
		    /* 排序 */
			and oddp.ORDER_NUM = :onlDragDatasetParam.orderNum
		</#if>
		<#if ( onlDragDatasetParam.izSearch )?? && onlDragDatasetParam.izSearch ?length gt 0>
		    /* 查询标识0否1是 默认0 */
			and oddp.IZ_SEARCH = :onlDragDatasetParam.izSearch
		</#if>
		<#if ( onlDragDatasetParam.widgetType )?? && onlDragDatasetParam.widgetType ?length gt 0>
		    /* 查询控件类型 */
			and oddp.WIDGET_TYPE = :onlDragDatasetParam.widgetType
		</#if>
		<#if ( onlDragDatasetParam.searchMode )?? && onlDragDatasetParam.searchMode ?length gt 0>
		    /* 查询模式1简单2范围 */
			and oddp.SEARCH_MODE = :onlDragDatasetParam.searchMode
		</#if>
		<#if ( onlDragDatasetParam.dictCode )?? && onlDragDatasetParam.dictCode ?length gt 0>
		    /* 字典 */
			and oddp.DICT_CODE = :onlDragDatasetParam.dictCode
		</#if>
		<#if ( onlDragDatasetParam.createBy )?? && onlDragDatasetParam.createBy ?length gt 0>
		    /* 创建人登录名称 */
			and oddp.CREATE_BY = :onlDragDatasetParam.createBy
		</#if>
	    <#if ( onlDragDatasetParam.createTime )??>
		    /* 创建日期 */
			and oddp.CREATE_TIME = :onlDragDatasetParam.createTime
		</#if>
		<#if ( onlDragDatasetParam.updateBy )?? && onlDragDatasetParam.updateBy ?length gt 0>
		    /* 更新人登录名称 */
			and oddp.UPDATE_BY = :onlDragDatasetParam.updateBy
		</#if>
	    <#if ( onlDragDatasetParam.updateTime )??>
		    /* 更新日期 */
			and oddp.UPDATE_TIME = :onlDragDatasetParam.updateTime
		</#if>