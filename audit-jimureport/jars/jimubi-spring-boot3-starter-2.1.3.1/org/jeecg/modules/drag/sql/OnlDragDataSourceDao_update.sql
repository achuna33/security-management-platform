UPDATE jimu_report_data_source
SET
    <#if onlDragDataSource.id ?exists>
       ID = :onlDragDataSource.id,
    </#if>
    <#if onlDragDataSource.name ?exists>
       NAME = :onlDragDataSource.name,
    </#if>
    <#if onlDragDataSource.reportId ?exists>
       REPORT_ID = :onlDragDataSource.reportId,
    </#if>
    <#if onlDragDataSource.code ?exists>
       CODE = :onlDragDataSource.code,
    </#if>
    <#if onlDragDataSource.remark ?exists>
       REMARK = :onlDragDataSource.remark,
    </#if>
    <#if onlDragDataSource.dbType ?exists>
       DB_TYPE = :onlDragDataSource.dbType,
    </#if>
    <#if onlDragDataSource.dbDriver ?exists>
       DB_DRIVER = :onlDragDataSource.dbDriver,
    </#if>
    <#if onlDragDataSource.dbUrl ?exists>
       DB_URL = :onlDragDataSource.dbUrl,
    </#if>
    <#if onlDragDataSource.dbUsername ?exists>
       DB_USERNAME = :onlDragDataSource.dbUsername,
    </#if>
    <#if onlDragDataSource.dbPassword ?exists>
       DB_PASSWORD = :onlDragDataSource.dbPassword,
    </#if>
    <#if onlDragDataSource.type ?exists>
       TYPE = :onlDragDataSource.type,
    </#if>
    <#if onlDragDataSource.createBy ?exists>
       CREATE_BY = :onlDragDataSource.createBy,
    </#if>
    <#if onlDragDataSource.createTime ?exists>
       CREATE_TIME = :onlDragDataSource.createTime,
    </#if>
    <#if onlDragDataSource.updateBy ?exists>
       UPDATE_BY = :onlDragDataSource.updateBy,
    </#if>
    <#if onlDragDataSource.updateTime ?exists>
       UPDATE_TIME = :onlDragDataSource.updateTime,
    </#if>
    <#if onlDragDataSource.connectTimes ?exists>
       CONNECT_TIMES = :onlDragDataSource.connectTimes,
    </#if>
    <#if onlDragDataSource.tenantId ?exists>
        /* 租户id */
        TENANT_ID = :onlDragDataSource.tenantId,
    </#if>
WHERE id = :onlDragDataSource.id