/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  com.alibaba.fastjson.JSONArray
 *  com.alibaba.fastjson.JSONObject
 *  lombok.Generated
 *  org.jeecgframework.minidao.pojo.MiniDaoPage
 *  org.jeecgframework.minidao.util.MiniDaoUtil
 *  org.jeecgframework.minidao.util.SnowflakeIdWorker
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.beans.factory.annotation.Autowired
 *  org.springframework.cache.annotation.Cacheable
 *  org.springframework.stereotype.Service
 */
package org.jeecg.modules.jmreport.desreport.service.a;

import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import lombok.Generated;
import org.jeecg.modules.jmreport.common.expetion.JimuReportException;
import org.jeecg.modules.jmreport.common.util.OkConvertUtils;
import org.jeecg.modules.jmreport.common.util.SqlInjectionUtil;
import org.jeecg.modules.jmreport.common.vo.JmDictModel;
import org.jeecg.modules.jmreport.config.JmReportBaseConfig;
import org.jeecg.modules.jmreport.config.client.JmReportTokenClient;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportDao;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportDictDao;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportDictItemDao;
import org.jeecg.modules.jmreport.desreport.entity.JimuReportDict;
import org.jeecg.modules.jmreport.desreport.model.JmPage;
import org.jeecg.modules.jmreport.desreport.service.IJimuReportDictService;
import org.jeecg.modules.jmreport.desreport.service.IJmreportNoSqlService;
import org.jeecg.modules.jmreport.desreport.util.h;
import org.jeecg.modules.jmreport.desreport.util.i;
import org.jeecg.modules.jmreport.dyndb.JmreportDataSourceCachePool;
import org.jeecg.modules.jmreport.dyndb.a;
import org.jeecg.modules.jmreport.dyndb.vo.JmreportDynamicDataSourceVo;
import org.jeecgframework.minidao.pojo.MiniDaoPage;
import org.jeecgframework.minidao.util.MiniDaoUtil;
import org.jeecgframework.minidao.util.SnowflakeIdWorker;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;

@Service(value="jimuDictServiceImpl")
public class d
implements IJimuReportDictService {
    @Generated
    private static final Logger a = LoggerFactory.getLogger(d.class);
    @Autowired
    private JimuReportDictDao reportDictDao;
    @Autowired
    private JimuReportDictItemDao reportDictItemDao;
    @Autowired
    private JmReportTokenClient jimuTokenClient;
    @Autowired
    private JmReportBaseConfig jmBaseConfig;
    @Autowired
    private a jmreportDynamicDbUtil;
    @Autowired
    private JimuReportDao reportDao;
    @Autowired
    IJmreportNoSqlService jmreportNoSqlService;

    @Override
    @Cacheable(value={"jmreport:cache:dict"}, key="#code", condition="#key != null", unless="#result == null || #result.size()==0")
    public List<JmDictModel> queryDictItemsByCode(String code) {
        a.debug("\u65e0\u7f13\u5b58dictCache\u7684\u65f6\u5019\u6267\u884c,code=" + code);
        List<JmDictModel> jmDictModels = this.reportDictDao.queryDictItemsByCode(code);
        return jmDictModels;
    }

    @Override
    @Cacheable(value={"jmreport:cache:dictTxt"}, key="#code+':'+#key", condition="#key != null", unless="#result == null")
    public String queryDictTextByKey(String code, String key) {
        a.debug("\u65e0\u7f13\u5b58dictText\u7684\u65f6\u5019\u8c03\u7528\u8fd9\u91cc\uff01code=" + code + " ,key=" + key);
        return this.reportDictDao.queryDictTextByKey(code, key);
    }

    @Override
    public Integer getDictCount(String dictCode) {
        return this.reportDictDao.getDictCount(dictCode);
    }

    @Override
    public Integer getEditDictCount(String dictCode, String id) {
        return this.reportDictDao.getEditDictCount(dictCode, id);
    }

    @Override
    public List<JimuReportDict> queryDeleteList(String username, String tenantId) {
        return this.reportDictDao.queryDeleteList(username, tenantId);
    }

    @Override
    public int updateDictDelFlag(Integer delFlag, String id) {
        return this.reportDictDao.updateDictDelFlag(delFlag, id);
    }

    @Override
    public void deleteOneDictPhysically(String id) {
        this.reportDictDao.deleteById(id);
        this.reportDictItemDao.deleteByDictId(id);
    }

    @Override
    public JmPage<JimuReportDict> queryPageList(JimuReportDict report, Integer pageNo, Integer pageSize) {
        if (OkConvertUtils.isNotEmpty(report.getDictName())) {
            report.setDictName("%" + report.getDictName() + "%");
        }
        if (OkConvertUtils.isNotEmpty(report.getDictCode())) {
            report.setDictCode("%" + report.getDictCode() + "%");
        }
        report.setDelFlag(org.jeecg.modules.jmreport.common.constant.a.b);
        MiniDaoPage<JimuReportDict> all = this.reportDictDao.getAll(report, pageNo, pageSize);
        JmPage<JimuReportDict> jmPage = h.a(all);
        return jmPage;
    }

    @Override
    public void save(JimuReportDict reportDict) {
        reportDict.setId(String.valueOf(SnowflakeIdWorker.generateId()));
        this.reportDictDao.insert(reportDict);
    }

    @Override
    public JimuReportDict getById(String id) {
        return this.reportDictDao.get(id);
    }

    @Override
    public Integer updateById(JimuReportDict reportDict) {
        return this.reportDictDao.update(reportDict);
    }

    @Override
    public void updateDelFlagByIds(String ids) {
        this.reportDictDao.updateDelFlagByIds(Arrays.asList(ids.split(",")));
    }

    @Override
    public JimuReportDict getByCode(String code) {
        return this.reportDictDao.getByCode(code);
    }

    @Override
    public int updateBatchDictDelFlag(List<String> ids) {
        return this.reportDictDao.updateBatchDictDelFlag(ids);
    }

    @Override
    public void batchRealDelete(List<String> ids) {
        this.reportDictDao.deleteBatchById(ids);
        this.reportDictItemDao.deleteBatchByDictId(ids);
    }

    @Override
    @Cacheable(value={"jmreport:cache:dict"}, key="#dictCode", condition="#key != null", unless="#result == null || #result.size()==0")
    public List<JmDictModel> queryDictListByCode(String dictCode, String fieldName, String text, String dbSource, String extJson, Integer pageNo, boolean queryAll) {
        List<JmDictModel> ls = null;
        if (dictCode != null && !"".equals(dictCode)) {
            Map<String, Object> systemParam = this.jimuTokenClient.getUserInfo(this.jimuTokenClient.getToken());
            if (((String)(dictCode = i.a((String)dictCode, systemParam, this.jmBaseConfig.getApiBasePath()))).contains("http")) {
                int pageSize = i.n(extJson);
                ls = this.a((String)dictCode, fieldName, text, pageNo, pageSize, queryAll, false);
            } else if (((String)dictCode).toLowerCase().indexOf("select") >= 0 && ((String)dictCode).toLowerCase().indexOf("from") >= 0) {
                boolean dataSourceSafe;
                boolean bl = dataSourceSafe = this.jmBaseConfig.getFirewall() != null ? this.jmBaseConfig.getFirewall().getDataSourceSafe() : false;
                if (dataSourceSafe && OkConvertUtils.isEmpty(dbSource)) {
                    throw new JimuReportException("\u5b89\u5168\u6a21\u5f0f\u4e0b\uff0c\u5b57\u5178\u67e5\u8be2\u4e0d\u5141\u8bb8\u4f7f\u7528\u5e73\u53f0\u6570\u636e\u6e90\uff08\u8bf7\u914d\u7f6e\u6570\u636e\u6e90\uff09\uff01");
                }
                dictCode = i.l((String)dictCode);
                SqlInjectionUtil.specialFilterContentForOnlineReport((String)dictCode);
                dictCode = "SELECT  dict.text,dict.value FROM (" + (String)dictCode + ") dict";
                HashMap<String, Object> sqlParamsMap = new HashMap<String, Object>(5);
                if (OkConvertUtils.isNotEmpty(text)) {
                    sqlParamsMap.put("dictText", "%" + text + "%");
                    dictCode = OkConvertUtils.isNotEmpty(dbSource) ? (String)dictCode + " WHERE  dict.text like :dictText" : (String)dictCode + " WHERE  dict.text like :sqlParamsMap.dictText";
                }
                int pageSize = i.n(extJson);
                if (OkConvertUtils.isNotEmpty(dbSource)) {
                    List<Map<String, Object>> list;
                    JmreportDynamicDataSourceVo dataSourceVo = JmreportDataSourceCachePool.getCacheDynamicDataSourceModel(dbSource);
                    String dbType = dataSourceVo.getDbType();
                    if ("FILES".equals(dbType)) {
                        dictCode = ((String)dictCode).replace("dict.value", "dict.`value`");
                        dictCode = MiniDaoUtil.createPageSql((String)"jdbc:mysql:", (String)dictCode, (int)pageNo, (int)pageSize);
                        list = this.jmreportNoSqlService.findListByCalcite(dbSource, (String)dictCode, sqlParamsMap);
                    } else {
                        dictCode = MiniDaoUtil.createPageSql((String)dataSourceVo.getDbUrl(), (String)dictCode, (int)pageNo, (int)pageSize);
                        list = this.jmreportDynamicDbUtil.b(dbSource, (String)dictCode, (Map<String, Object>)sqlParamsMap);
                    }
                    ls = i.c(list);
                } else {
                    MiniDaoPage<JmDictModel> miniDaoPage = this.reportDao.queryDictBySqlPage((String)dictCode, pageNo, pageSize, sqlParamsMap);
                    ls = miniDaoPage.getResults();
                }
            } else {
                ls = this.queryDictItemsByCode((String)dictCode);
            }
        }
        return ls;
    }

    public List<JmDictModel> a(String apiUrl, String dbFieldName, String searchText, Integer pageNo, Integer pageSize, boolean queryAll, boolean initValue) {
        a.debug("\u62a5\u8868API getApiDictValue(\u83b7\u53d6api\u5b57\u5178)");
        a.debug("\u62a5\u8868API getApiDictValue(\u83b7\u53d6api\u5b57\u5178)\u539f\u59cbapi =" + (String)apiUrl);
        String token = this.jimuTokenClient.getToken();
        Map<String, Object> systemParam = this.jimuTokenClient.getUserInfo(token);
        apiUrl = i.a((String)apiUrl, systemParam, this.jmBaseConfig.getApiBasePath());
        if (((String)apiUrl).contains("'")) {
            apiUrl = ((String)apiUrl).replace("'", "");
        }
        String params = "pageNo=" + pageNo + "&pageSize=" + pageSize + "&queryAll=" + queryAll;
        params = initValue ? params + "&initValue=" + OkConvertUtils.getString(searchText, "") : params + "&searchText=" + OkConvertUtils.getString(searchText, "");
        apiUrl = ((String)apiUrl).contains("?") ? (String)apiUrl + "&" + params : (String)apiUrl + "?" + params;
        if (dbFieldName != null && !"".equals(dbFieldName)) {
            apiUrl = ((String)apiUrl).contains("?") ? (String)apiUrl + "&dictCode=" + dbFieldName : (String)apiUrl + "?dictCode=" + dbFieldName;
        }
        a.debug("\u62a5\u8868API getApiDictValue(\u83b7\u53d6api\u5b57\u5178)\u66ff\u6362\u53c2\u6570\u540e\u7684api =" + (String)apiUrl);
        try {
            String apiResult = i.b((String)apiUrl, null);
            JSONArray jsonArray = JSONObject.parseArray((String)apiResult);
            ArrayList<JmDictModel> list = new ArrayList<JmDictModel>();
            for (int i2 = 0; i2 < jsonArray.size(); ++i2) {
                JSONObject jsonObject = jsonArray.getJSONObject(i2);
                Object text = jsonObject.get((Object)"text");
                Object value = jsonObject.get((Object)"value");
                if (OkConvertUtils.isEmpty(text) || OkConvertUtils.isEmpty(value)) {
                    return null;
                }
                JmDictModel dictModel = new JmDictModel();
                dictModel.setText(text.toString());
                dictModel.setValue(value.toString());
                list.add(dictModel);
            }
            a.debug("\u62a5\u8868API \u8bf7\u6c42\u7ed3\u679c\u8fd4\u56de\u6570\u91cf\uff1a" + list.size());
            return list;
        }
        catch (Exception e) {
            return null;
        }
    }

    @Override
    public List<JmDictModel> queryTableDictItemsByCode(String table, String text, String code) {
        SqlInjectionUtil.specialFilterContentForOnlineReport(table);
        return this.reportDictDao.queryTableDictItemsByCode(table, text, code);
    }

    @Override
    public Map<String, List<JmDictModel>> getManyDictItems(List<String> dictCodeList) {
        List<JmDictModel> list = this.reportDictDao.queryDictItemsByCodeList(dictCodeList);
        HashMap<String, List<JmDictModel>> dictMap = new HashMap<String, List<JmDictModel>>(5);
        for (JmDictModel dict : list) {
            List dictItemList = dictMap.computeIfAbsent(dict.getDictCode(), i -> new ArrayList());
            dictItemList.add(new JmDictModel(dict.getValue(), dict.getText()));
        }
        return dictMap;
    }

    @Override
    public List<JmDictModel> queryDictListByInitValue(String dictCode, String fieldName, String text, String dbSource) {
        List<JmDictModel> ls = null;
        if (dictCode != null && !"".equals(dictCode)) {
            Map<String, Object> systemParam = this.jimuTokenClient.getUserInfo(this.jimuTokenClient.getToken());
            if ((dictCode = i.a(dictCode, systemParam, this.jmBaseConfig.getApiBasePath())).contains("http")) {
                ls = this.a(dictCode, fieldName, text, 1, 100, true, true);
            } else if (dictCode.toLowerCase().indexOf("select") >= 0 && dictCode.toLowerCase().indexOf("from") >= 0) {
                boolean dataSourceSafe;
                boolean bl = dataSourceSafe = this.jmBaseConfig.getFirewall() != null ? this.jmBaseConfig.getFirewall().getDataSourceSafe() : false;
                if (dataSourceSafe && OkConvertUtils.isEmpty(dbSource)) {
                    throw new JimuReportException("\u5b89\u5168\u6a21\u5f0f\u4e0b\uff0c\u5b57\u5178\u67e5\u8be2\u4e0d\u5141\u8bb8\u4f7f\u7528\u5e73\u53f0\u6570\u636e\u6e90\uff08\u8bf7\u914d\u7f6e\u6570\u636e\u6e90\uff09\uff01");
                }
                dictCode = i.l(dictCode);
                SqlInjectionUtil.specialFilterContentForOnlineReport(dictCode);
                String sql = "SELECT dict.text,dict.value FROM (" + dictCode + ") dict";
                HashMap<String, Object> sqlParamsMap = new HashMap<String, Object>(5);
                if (OkConvertUtils.isEmpty(text)) {
                    return ls;
                }
                sqlParamsMap.put("dictText", Arrays.asList(text.split(",")));
                if (OkConvertUtils.isNotEmpty(dbSource)) {
                    sql = sql + " WHERE  dict.value in( :dictText)";
                    List<Map<String, Object>> list = this.jmreportDynamicDbUtil.b(dbSource, sql, (Map<String, Object>)sqlParamsMap);
                    ls = i.c(list);
                } else {
                    sql = sql + " WHERE  dict.value in( :sqlParamsMap.dictText)";
                    MiniDaoPage<JmDictModel> miniDaoPage = this.reportDao.queryInitValueDict(sql, sqlParamsMap);
                    ls = miniDaoPage.getResults();
                }
            }
        }
        return ls;
    }
}
