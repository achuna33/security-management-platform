SELECT jrm.id, jrm.name, jrm.label, jrm.del_flag, jrm.create_by, jrm.create_time, jrm.update_by, jrm.update_time FROM jimu_report_map jrm where 1=1
   <#if ( jimuDragMap.id )?? && jimuDragMap.id ?length gt 0>
        /* id */
        and jrm.ID = :jimuDragMap.id
   </#if>
    <#if ( jimuDragMap.createBy )?? && jimuDragMap.createBy ?length gt 0>
        /* 创建人 */
        and jrm.CREATE_BY = :jimuDragMap.createBy
    </#if>
    <#if ( jimuDragMap.createTime )??>
        /* 创建日期 */
        and jrm.CREATE_TIME = :jimuDragMap.createTime
    </#if>
    <#if ( jimuDragMap.updateBy )?? && jimuDragMap.updateBy ?length gt 0>
        /* 更新人 */
        and jrm.UPDATE_BY = :jimuDragMap.updateBy
    </#if>
    <#if ( jimuDragMap.updateTime )??>
        /* 更新日期 */
        and jrm.UPDATE_TIME = :jimuDragMap.updateTime
    </#if>
    <#if ( jimuDragMap.name )?? && jimuDragMap.name ?length gt 0>
        /* 地图名称 */
        and jrm.NAME like :jimuDragMap.name
    </#if>
    <#if ( jimuDragMap.data )?? && jimuDragMap.data ?length gt 0>
        /* 地图数据 */
        and jrm.DATA = :jimuDragMap.data
    </#if>
    <#if ( jimuDragMap.delFlag )?? && jimuDragMap.delFlag ?length gt 0>
        /* 0表示未删除,1表示删除 */
        and jrm.DEL_FLAG = :jimuDragMap.delFlag
    </#if>
    <#if ( jimuDragMap.label )?? && jimuDragMap.label ?length gt 0>
        /* 地图名称 */
        and jrm.LABEL like :jimuDragMap.label
    </#if>
order by create_time desc