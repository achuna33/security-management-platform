		<#if ( onlDragDatasetItem.id )?? && onlDragDatasetItem.id ?length gt 0>
		    /* id */
			and oddi.ID = :onlDragDatasetItem.id
		</#if>
		<#if ( onlDragDatasetItem.headId )?? && onlDragDatasetItem.headId ?length gt 0>
		    /* 主表ID */
			and oddi.HEAD_ID = :onlDragDatasetItem.headId
		</#if>
		<#if ( onlDragDatasetItem.fieldName )?? && onlDragDatasetItem.fieldName ?length gt 0>
		    /* 字段名 */
			and oddi.FIELD_NAME = :onlDragDatasetItem.fieldName
		</#if>
		<#if ( onlDragDatasetItem.fieldTxt )?? && onlDragDatasetItem.fieldTxt ?length gt 0>
		    /* 字段文本 */
			and oddi.FIELD_TXT = :onlDragDatasetItem.fieldTxt
		</#if>
		<#if ( onlDragDatasetItem.fieldType )?? && onlDragDatasetItem.fieldType ?length gt 0>
		    /* 字段类型 */
			and oddi.FIELD_TYPE = :onlDragDatasetItem.fieldType
		</#if>
		<#if ( onlDragDatasetItem.widgetType )?? && onlDragDatasetItem.widgetType ?length gt 0>
		    /* 控件类型 */
			and oddi.WIDGET_TYPE = :onlDragDatasetItem.widgetType
		</#if>
		<#if ( onlDragDatasetItem.dictCode )?? && onlDragDatasetItem.dictCode ?length gt 0>
		    /* 字典Code */
			and oddi.DICT_CODE = :onlDragDatasetItem.dictCode
		</#if>
		<#if ( onlDragDatasetItem.izShow )?? && onlDragDatasetItem.izShow ?length gt 0>
		    /* 是否列表显示 */
			and oddi.IZ_SHOW = :onlDragDatasetItem.izShow
		</#if>
		<#if ( onlDragDatasetItem.izSearch )?? && onlDragDatasetItem.izSearch ?length gt 0>
		    /* 是否查询 */
			and oddi.IZ_SEARCH = :onlDragDatasetItem.izSearch
		</#if>
		<#if ( onlDragDatasetItem.izTotal )?? && onlDragDatasetItem.izTotal ?length gt 0>
		    /* 是否计算总计（仅对数值有效） */
			and oddi.IZ_TOTAL = :onlDragDatasetItem.izTotal
		</#if>
		<#if ( onlDragDatasetItem.searchMode )?? && onlDragDatasetItem.searchMode ?length gt 0>
		    /* 查询模式 */
			and oddi.SEARCH_MODE = :onlDragDatasetItem.searchMode
		</#if>
		<#if ( onlDragDatasetItem.orderNum )?? && onlDragDatasetItem.orderNum ?length gt 0>
		    /* 排序 */
			and oddi.ORDER_NUM = :onlDragDatasetItem.orderNum
		</#if>
		<#if ( onlDragDatasetItem.createBy )?? && onlDragDatasetItem.createBy ?length gt 0>
		    /* 创建人 */
			and oddi.CREATE_BY = :onlDragDatasetItem.createBy
		</#if>
	    <#if ( onlDragDatasetItem.createTime )??>
		    /* 创建时间 */
			and oddi.CREATE_TIME = :onlDragDatasetItem.createTime
		</#if>
		<#if ( onlDragDatasetItem.updateBy )?? && onlDragDatasetItem.updateBy ?length gt 0>
		    /* 修改人 */
			and oddi.UPDATE_BY = :onlDragDatasetItem.updateBy
		</#if>
	    <#if ( onlDragDatasetItem.updateTime )??>
		    /* 修改时间 */
			and oddi.UPDATE_TIME = :onlDragDatasetItem.updateTime
		</#if>