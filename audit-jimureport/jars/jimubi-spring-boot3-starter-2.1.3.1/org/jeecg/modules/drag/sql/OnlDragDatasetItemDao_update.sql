UPDATE onl_drag_dataset_item
SET 
	   <#if onlDragDatasetItem.id ?exists>
		   ID = :onlDragDatasetItem.id,
		</#if>
	   <#if onlDragDatasetItem.headId ?exists>
		   HEAD_ID = :onlDragDatasetItem.headId,
		</#if>
	   <#if onlDragDatasetItem.fieldName ?exists>
		   FIELD_NAME = :onlDragDatasetItem.fieldName,
		</#if>
	   <#if onlDragDatasetItem.fieldTxt ?exists>
		   FIELD_TXT = :onlDragDatasetItem.fieldTxt,
		</#if>
	   <#if onlDragDatasetItem.fieldType ?exists>
		   FIELD_TYPE = :onlDragDatasetItem.fieldType,
		</#if>
	   <#if onlDragDatasetItem.widgetType ?exists>
		   WIDGET_TYPE = :onlDragDatasetItem.widgetType,
		</#if>
	   <#if onlDragDatasetItem.dictTable ?exists>
		   DICT_TABLE = :onlDragDatasetItem.dictTable,
		</#if>
	   <#if onlDragDatasetItem.dictCode ?exists>
		   DICT_CODE = :onlDragDatasetItem.dictCode,
		</#if>
	   <#if onlDragDatasetItem.dictText ?exists>
		   DICT_TEXT = :onlDragDatasetItem.dictText,
		</#if>
	   <#if onlDragDatasetItem.izShow ?exists>
		   IZ_SHOW = :onlDragDatasetItem.izShow,
		</#if>
	   <#if onlDragDatasetItem.izSearch ?exists>
		   IZ_SEARCH = :onlDragDatasetItem.izSearch,
		</#if>
	   <#if onlDragDatasetItem.izTotal ?exists>
		   IZ_TOTAL = :onlDragDatasetItem.izTotal,
		</#if>
	   <#if onlDragDatasetItem.searchMode ?exists>
		   SEARCH_MODE = :onlDragDatasetItem.searchMode,
		</#if>
	   <#if onlDragDatasetItem.orderNum ?exists>
		   ORDER_NUM = :onlDragDatasetItem.orderNum,
		</#if>
	   <#if onlDragDatasetItem.createBy ?exists>
		   CREATE_BY = :onlDragDatasetItem.createBy,
		</#if>
	    <#if onlDragDatasetItem.createTime ?exists>
		   CREATE_TIME = :onlDragDatasetItem.createTime,
		</#if>
	   <#if onlDragDatasetItem.updateBy ?exists>
		   UPDATE_BY = :onlDragDatasetItem.updateBy,
		</#if>
	    <#if onlDragDatasetItem.updateTime ?exists>
		   UPDATE_TIME = :onlDragDatasetItem.updateTime,
		</#if>
WHERE id = :onlDragDatasetItem.id