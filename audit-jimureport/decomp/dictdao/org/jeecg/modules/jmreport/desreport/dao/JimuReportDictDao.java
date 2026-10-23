/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  org.jeecgframework.minidao.annotation.Param
 *  org.jeecgframework.minidao.annotation.ResultType
 *  org.jeecgframework.minidao.annotation.Sql
 *  org.jeecgframework.minidao.pojo.MiniDaoPage
 *  org.springframework.stereotype.Repository
 */
package org.jeecg.modules.jmreport.desreport.dao;

import java.util.List;
import org.jeecg.modules.jmreport.common.vo.JmDictModel;
import org.jeecg.modules.jmreport.desreport.entity.JimuReportDict;
import org.jeecgframework.minidao.annotation.Param;
import org.jeecgframework.minidao.annotation.ResultType;
import org.jeecgframework.minidao.annotation.Sql;
import org.jeecgframework.minidao.pojo.MiniDaoPage;
import org.springframework.stereotype.Repository;

@Repository
public interface JimuReportDictDao {
    @Sql(value="SELECT * FROM jimu_dict WHERE ID = :id")
    public JimuReportDict get(@Param(value="id") String var1);

    @Sql(value="SELECT * FROM jimu_dict WHERE DICT_CODE = :code")
    public JimuReportDict getByCode(@Param(value="code") String var1);

    public int update(@Param(value="reportDict") JimuReportDict var1);

    public void insert(@Param(value="reportDict") JimuReportDict var1);

    @ResultType(value=JimuReportDict.class)
    public MiniDaoPage<JimuReportDict> getAll(@Param(value="reportDict") JimuReportDict var1, @Param(value="page") int var2, @Param(value="rows") int var3);

    @Sql(value="DELETE from jimu_dict WHERE ID = :id")
    public void delete(@Param(value="id") String var1);

    @Sql(value="DELETE from jimu_dict WHERE ID = :id")
    public void deleteById(@Param(value="id") String var1);

    @Sql(value="select count(*) from jimu_dict where dict_code = :dictCode")
    public Integer getDictCount(@Param(value="dictCode") String var1);

    @Sql(value="update jimu_dict set del_flag= :delFlag where id= :id")
    public Integer updateDictDelFlag(@Param(value="delFlag") Integer var1, @Param(value="id") String var2);

    @Sql(value="update jimu_dict set del_flag=1 where id in(:ids)")
    public void updateDelFlagByIds(@Param(value="ids") List<String> var1);

    @ResultType(value=JimuReportDict.class)
    public List<JimuReportDict> queryDeleteList(@Param(value="username") String var1, @Param(value="tenantId") String var2);

    @Sql(value="select count(*) from jimu_dict where dict_code= :dictCode and id!= :id")
    public Integer getEditDictCount(@Param(value="dictCode") String var1, @Param(value="id") String var2);

    @ResultType(value=JmDictModel.class)
    public List<JmDictModel> queryDictItemsByCode(@Param(value="code") String var1);

    @ResultType(value=String.class)
    public String queryDictTextByKey(@Param(value="code") String var1, @Param(value="key") String var2);

    @Sql(value="update jimu_dict set del_flag=0 where id in(:ids)")
    public int updateBatchDictDelFlag(@Param(value="ids") List<String> var1);

    @Sql(value="DELETE from jimu_dict WHERE ID in(:ids)")
    public void deleteBatchById(@Param(value="ids") List<String> var1);

    @ResultType(value=JmDictModel.class)
    public List<JmDictModel> queryTableDictItemsByCode(@Param(value="table") String var1, @Param(value="text") String var2, @Param(value="code") String var3);

    @ResultType(value=JmDictModel.class)
    public List<JmDictModel> queryDictItemsByCodeList(@Param(value="dictCodeList") List<String> var1);
}
