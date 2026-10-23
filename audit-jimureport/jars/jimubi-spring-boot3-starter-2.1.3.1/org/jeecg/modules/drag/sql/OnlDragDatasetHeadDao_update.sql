UPDATE onl_drag_dataset_head
SET 
	   <#if onlDragDatasetHead.id ?exists>
		   ID = :onlDragDatasetHead.id,
		</#if>
	   <#if onlDragDatasetHead.name ?exists>
		   NAME = :onlDragDatasetHead.name,
		</#if>
	   <#if onlDragDatasetHead.code ?exists>
		   CODE = :onlDragDatasetHead.code,
		</#if>
	   <#if onlDragDatasetHead.parentId ?exists>
		   PARENT_ID = :onlDragDatasetHead.parentId,
		</#if>
	   <#if onlDragDatasetHead.dbSource ?exists>
		   DB_SOURCE = :onlDragDatasetHead.dbSource,
		</#if>
	   <#if onlDragDatasetHead.querySql ?exists>
		   QUERY_SQL = :onlDragDatasetHead.querySql,
		</#if>
	   <#if onlDragDatasetHead.content ?exists>
		   CONTENT = :onlDragDatasetHead.content,
		</#if>
	   <#if onlDragDatasetHead.izAgent ?exists>
		   IZ_AGENT = :onlDragDatasetHead.izAgent,
		</#if>
	   <#if onlDragDatasetHead.dataType ?exists>
		   DATA_TYPE = :onlDragDatasetHead.dataType,
		</#if>
	   <#if onlDragDatasetHead.apiMethod ?exists>
		   API_METHOD = :onlDragDatasetHead.apiMethod,
		</#if>
        <#if onlDragDatasetHead.lowAppId ?exists>
           LOW_APP_ID = :onlDragDatasetHead.lowAppId,
        </#if>
        <#if onlDragDatasetHead.tenantId ?exists>
           TENANT_ID = :onlDragDatasetHead.tenantId,
        </#if>
	    <#if onlDragDatasetHead.createTime ?exists>
		   CREATE_TIME = :onlDragDatasetHead.createTime,
		</#if>
	   <#if onlDragDatasetHead.createBy ?exists>
		   CREATE_BY = :onlDragDatasetHead.createBy,
		</#if>
	    <#if onlDragDatasetHead.updateTime ?exists>
		   UPDATE_TIME = :onlDragDatasetHead.updateTime,
		</#if>
	   <#if onlDragDatasetHead.updateBy ?exists>
		   UPDATE_BY = :onlDragDatasetHead.updateBy,
		</#if>
WHERE id = :onlDragDatasetHead.id