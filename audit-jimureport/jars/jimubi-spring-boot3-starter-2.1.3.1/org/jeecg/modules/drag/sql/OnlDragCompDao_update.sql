UPDATE onl_drag_comp
SET 
	   <#if onlDragComp.id ?exists>
		   ID = :onlDragComp.id,
		</#if>
	   <#if onlDragComp.parentId ?exists>
		   PARENT_ID = :onlDragComp.parentId,
		</#if>
	   <#if onlDragComp.compName ?exists>
		   COMP_NAME = :onlDragComp.compName,
		</#if>
	   <#if onlDragComp.compType ?exists>
		   COMP_TYPE = :onlDragComp.compType,
		</#if>
	   <#if onlDragComp.icon ?exists>
		   ICON = :onlDragComp.icon,
		</#if>
	   <#if onlDragComp.orderNum ?exists>
		   ORDER_NUM = :onlDragComp.orderNum,
		</#if>
	   <#if onlDragComp.typeId ?exists>
		   TYPE_ID = :onlDragComp.typeId,
		</#if>
	   <#if onlDragComp.compConfig ?exists>
		   COMP_CONFIG = :onlDragComp.compConfig,
		</#if>
	   <#if onlDragComp.status ?exists>
		   STATUS = :onlDragComp.status,
		</#if>
	   <#if onlDragComp.createBy ?exists>
		   CREATE_BY = :onlDragComp.createBy,
		</#if>
	    <#if onlDragComp.createTime ?exists>
		   CREATE_TIME = :onlDragComp.createTime,
		</#if>
	   <#if onlDragComp.updateBy ?exists>
		   UPDATE_BY = :onlDragComp.updateBy,
		</#if>
	    <#if onlDragComp.updateTime ?exists>
		   UPDATE_TIME = :onlDragComp.updateTime,
		</#if>
WHERE id = :onlDragComp.id