UPDATE onl_drag_dataset_param
SET 
	   <#if onlDragDatasetParam.id ?exists>
		   ID = :onlDragDatasetParam.id,
		</#if>
	   <#if onlDragDatasetParam.headId ?exists>
		   HEAD_ID = :onlDragDatasetParam.headId,
		</#if>
	   <#if onlDragDatasetParam.paramName ?exists>
		   PARAM_NAME = :onlDragDatasetParam.paramName,
		</#if>
	   <#if onlDragDatasetParam.paramTxt ?exists>
		   PARAM_TXT = :onlDragDatasetParam.paramTxt,
		</#if>
	   <#if onlDragDatasetParam.paramValue ?exists>
		   PARAM_VALUE = :onlDragDatasetParam.paramValue,
		</#if>
	   <#if onlDragDatasetParam.orderNum ?exists>
		   ORDER_NUM = :onlDragDatasetParam.orderNum,
		</#if>
	   <#if onlDragDatasetParam.izSearch ?exists>
		   IZ_SEARCH = :onlDragDatasetParam.izSearch,
		</#if>
	   <#if onlDragDatasetParam.widgetType ?exists>
		   WIDGET_TYPE = :onlDragDatasetParam.widgetType,
		</#if>
	   <#if onlDragDatasetParam.searchMode ?exists>
		   SEARCH_MODE = :onlDragDatasetParam.searchMode,
		</#if>
	   <#if onlDragDatasetParam.dictCode ?exists>
		   DICT_CODE = :onlDragDatasetParam.dictCode,
		</#if>
	   <#if onlDragDatasetParam.createBy ?exists>
		   CREATE_BY = :onlDragDatasetParam.createBy,
		</#if>
	    <#if onlDragDatasetParam.createTime ?exists>
		   CREATE_TIME = :onlDragDatasetParam.createTime,
		</#if>
	   <#if onlDragDatasetParam.updateBy ?exists>
		   UPDATE_BY = :onlDragDatasetParam.updateBy,
		</#if>
	    <#if onlDragDatasetParam.updateTime ?exists>
		   UPDATE_TIME = :onlDragDatasetParam.updateTime,
		</#if>
WHERE id = :onlDragDatasetParam.id