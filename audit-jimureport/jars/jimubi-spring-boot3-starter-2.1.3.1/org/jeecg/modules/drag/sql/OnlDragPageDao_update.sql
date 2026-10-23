UPDATE onl_drag_page
SET 
	   <#if onlDragPage.id ?exists>
		   ID = :onlDragPage.id,
		</#if>
	   <#if onlDragPage.name ?exists>
		   NAME = :onlDragPage.name,
		</#if>
	   <#if onlDragPage.path ?exists>
		   PATH = :onlDragPage.path,
		</#if>
	   <#if onlDragPage.coverUrl ?exists>
		   COVER_URL = :onlDragPage.coverUrl,
		</#if>
	   <#if onlDragPage.desJson ?exists>
           DES_JSON = :onlDragPage.desJson,
		</#if>
	   <#if onlDragPage.template ?exists>
		   TEMPLATE = :onlDragPage.template,
		</#if>
	   <#if onlDragPage.protectionCode ?exists>
		   PROTECTION_CODE = :onlDragPage.protectionCode,
		</#if>
	   <#if onlDragPage.type ?exists>
		   TYPE = :onlDragPage.type,
		</#if>
	   <#if onlDragPage.izTemplate ?exists>
           iz_template = :onlDragPage.izTemplate,
		</#if>
        <#if onlDragPage.theme ?exists>
           theme = :onlDragPage.theme,
        </#if>
        <#if onlDragPage.style ?exists>
          style = :onlDragPage.style,
        </#if>
        <#if onlDragPage.designType ?exists>
            DESIGN_TYPE = :onlDragPage.designType,
        </#if>
        <#if onlDragPage.backgroundColor ?exists>
             background_color = :onlDragPage.backgroundColor,
        </#if>
        <#if onlDragPage.backgroundImage ?exists>
         background_image = :onlDragPage.backgroundImage,
        </#if>
        <#if onlDragPage.lowAppId ?exists>
          LOW_APP_ID = :onlDragPage.lowAppId,
        </#if>
        <#if onlDragPage.tenantId ?exists>
          TENANT_ID = :onlDragPage.tenantId,
        </#if>
	   <#if onlDragPage.createBy ?exists>
		   CREATE_BY = :onlDragPage.createBy,
		</#if>
	    <#if onlDragPage.createTime ?exists>
		   CREATE_TIME = :onlDragPage.createTime,
		</#if>
	   <#if onlDragPage.updateBy ?exists>
		   UPDATE_BY = :onlDragPage.updateBy,
		</#if>
	    <#if onlDragPage.updateTime ?exists>
		   UPDATE_TIME = :onlDragPage.updateTime,
		</#if>
        <#if onlDragPage.updateCount ?exists>
          UPDATE_COUNT = :onlDragPage.updateCount + 1,
        </#if>
        <#if onlDragPage.visitsNum ?exists>
          VISITS_NUM = :onlDragPage.visitsNum,
        </#if>
        <#if onlDragPage.delFlag ?exists>
          DEL_FLAG = :onlDragPage.delFlag,
        </#if>
WHERE id = :onlDragPage.id
<#if onlDragPage.updateCount ?exists>
AND update_count = :onlDragPage.updateCount
</#if>