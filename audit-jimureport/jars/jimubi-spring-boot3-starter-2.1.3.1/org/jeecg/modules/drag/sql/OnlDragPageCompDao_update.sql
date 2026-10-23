UPDATE onl_drag_page_comp
SET 
	   <#if onlDragPageComp.id ?exists>
		   ID = :onlDragPageComp.id,
		</#if>
	   <#if onlDragPageComp.parentId ?exists>
		   PARENT_ID = :onlDragPageComp.parentId,
		</#if>
	   <#if onlDragPageComp.pageId ?exists>
		   PAGE_ID = :onlDragPageComp.pageId,
		</#if>
	   <#if onlDragPageComp.compId ?exists>
		   COMP_ID = :onlDragPageComp.compId,
		</#if>
	   <#if onlDragPageComp.component ?exists>
		   COMPONENT = :onlDragPageComp.component,
		</#if>
	   <#if onlDragPageComp.config ?exists>
		   CONFIG = :onlDragPageComp.config,
		</#if>
	   <#if onlDragPageComp.createBy ?exists>
		   CREATE_BY = :onlDragPageComp.createBy,
		</#if>
	    <#if onlDragPageComp.createTime ?exists>
		   CREATE_TIME = :onlDragPageComp.createTime,
		</#if>
	   <#if onlDragPageComp.updateBy ?exists>
		   UPDATE_BY = :onlDragPageComp.updateBy,
		</#if>
	    <#if onlDragPageComp.updateTime ?exists>
		   UPDATE_TIME = :onlDragPageComp.updateTime,
		</#if>
WHERE id = :onlDragPageComp.id