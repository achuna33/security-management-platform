/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  cn.hutool.core.text.StrFormatter
 *  cn.hutool.core.util.ObjectUtil
 *  com.alibaba.fastjson.JSON
 *  com.alibaba.fastjson.JSONArray
 *  com.alibaba.fastjson.JSONObject
 *  com.alibaba.fastjson.parser.Feature
 *  com.alibaba.fastjson.serializer.SerializerFeature
 *  lombok.Generated
 *  org.apache.commons.lang.StringUtils
 *  org.apache.commons.lang3.ObjectUtils
 *  org.apache.commons.lang3.StringUtils
 *  org.jeecg.modules.jmreport.common.vo.JmDictModel
 *  org.jeecg.modules.jmreport.config.JmReportBaseConfig
 *  org.jeecg.modules.jmreport.config.client.JmReportTokenClient
 *  org.jeecg.modules.jmreport.desreport.service.IJimuReportDictService
 *  org.jeecg.modules.jmreport.desreport.service.IJmReportDbService
 *  org.jeecg.modules.jmreport.desreport.service.IJmreportNoSqlService
 *  org.jeecgframework.minidao.pojo.MiniDaoPage
 *  org.jeecgframework.minidao.util.MiniDaoUtil
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.beans.BeanUtils
 *  org.springframework.beans.factory.annotation.Autowired
 *  org.springframework.cache.annotation.Cacheable
 *  org.springframework.context.annotation.Lazy
 *  org.springframework.http.ResponseEntity
 *  org.springframework.jdbc.UncategorizedSQLException
 *  org.springframework.stereotype.Service
 *  org.springframework.transaction.annotation.Transactional
 *  org.springframework.util.CollectionUtils
 *  org.springframework.web.client.ResourceAccessException
 */
package org.jeecg.modules.drag.service.a;

import cn.hutool.core.text.StrFormatter;
import cn.hutool.core.util.ObjectUtil;
import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.alibaba.fastjson.parser.Feature;
import com.alibaba.fastjson.serializer.SerializerFeature;
import java.sql.SQLSyntaxErrorException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import lombok.Generated;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.lang3.ObjectUtils;
import org.jeecg.modules.drag.config.common.Result;
import org.jeecg.modules.drag.config.dynamicdb.b;
import org.jeecg.modules.drag.config.page.DragPage;
import org.jeecg.modules.drag.dao.JimuDragMapDao;
import org.jeecg.modules.drag.dao.OnlDragDataSourceDao;
import org.jeecg.modules.drag.dao.OnlDragDatasetHeadDao;
import org.jeecg.modules.drag.dao.OnlDragDatasetItemDao;
import org.jeecg.modules.drag.dao.OnlDragDatasetParamDao;
import org.jeecg.modules.drag.dao.OnlDragPageCompDao;
import org.jeecg.modules.drag.entity.JimuDragMap;
import org.jeecg.modules.drag.entity.OnlDragDataSource;
import org.jeecg.modules.drag.entity.OnlDragDatasetHead;
import org.jeecg.modules.drag.entity.OnlDragDatasetItem;
import org.jeecg.modules.drag.entity.OnlDragDatasetParam;
import org.jeecg.modules.drag.entity.OnlDragPageComp;
import org.jeecg.modules.drag.exception.OnlDragException;
import org.jeecg.modules.drag.service.IOnlDragDatasetHeadService;
import org.jeecg.modules.drag.service.IOnlDragExternalService;
import org.jeecg.modules.drag.service.IOnlDragSqlService;
import org.jeecg.modules.drag.util.DataSetUtil;
import org.jeecg.modules.drag.util.b.a;
import org.jeecg.modules.drag.util.h;
import org.jeecg.modules.drag.util.j;
import org.jeecg.modules.drag.util.k;
import org.jeecg.modules.drag.vo.DragDictModel;
import org.jeecg.modules.drag.vo.OnlDragDatasetHeadPage;
import org.jeecg.modules.drag.vo.OnlDragDatasetVo;
import org.jeecg.modules.drag.vo.OnlDragLoginUserVo;
import org.jeecg.modules.jmreport.common.vo.JmDictModel;
import org.jeecg.modules.jmreport.config.JmReportBaseConfig;
import org.jeecg.modules.jmreport.config.client.JmReportTokenClient;
import org.jeecg.modules.jmreport.desreport.service.IJimuReportDictService;
import org.jeecg.modules.jmreport.desreport.service.IJmReportDbService;
import org.jeecg.modules.jmreport.desreport.service.IJmreportNoSqlService;
import org.jeecgframework.minidao.pojo.MiniDaoPage;
import org.jeecgframework.minidao.util.MiniDaoUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.BeanUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.context.annotation.Lazy;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.UncategorizedSQLException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.CollectionUtils;
import org.springframework.web.client.ResourceAccessException;

@Service(value="onlDragDatasetHeadServiceImpl")
public class f
implements IOnlDragDatasetHeadService {
    @Generated
    private static final Logger a = LoggerFactory.getLogger(f.class);
    @Autowired
    private OnlDragDatasetHeadDao onlDragDatasetHeadDao;
    @Autowired
    private OnlDragDatasetItemDao onlDragDatasetItemDao;
    @Autowired
    private OnlDragDatasetParamDao onlDragDatasetParamDao;
    @Autowired
    private OnlDragDataSourceDao onlDragDatasourceDao;
    @Autowired
    private b onlDragDynamicDbUtil;
    @Autowired
    @Lazy
    private IOnlDragExternalService onlDragExternalService;
    @Autowired
    private IOnlDragSqlService onlDragSqlService;
    @Autowired
    private OnlDragPageCompDao onlDragPageCompDao;
    @Autowired
    private JimuDragMapDao jimuDragMapDao;
    @Lazy
    @Autowired
    private JmReportTokenClient dragTokenClient;
    @Autowired
    @Lazy
    private org.jeecg.modules.drag.util.f redisUtil;
    @Autowired
    private JmReportBaseConfig jmBaseConfig;
    @Autowired
    @Lazy
    private IJimuReportDictService reportDictService;
    @Autowired
    @Lazy
    private IJmreportNoSqlService jmNoSqlService;
    @Autowired
    @Lazy
    private IJmReportDbService jmDbService;

    @Override
    @Transactional(rollbackFor={Exception.class})
    public Result saveDataSetGroup(OnlDragDatasetHead onlDragDatasetHead) {
        int result = this.onlDragDatasetHeadDao.insert(onlDragDatasetHead);
        if (result > 0) {
            return Result.OK("\u6dfb\u52a0\u6210\u529f\uff01", onlDragDatasetHead);
        }
        return Result.error("\u6dfb\u52a0\u5931\u8d25\uff01");
    }

    @Override
    @Transactional(rollbackFor={Exception.class})
    public Result updateDataSetGroup(OnlDragDatasetHead onlDragDatasetHead) {
        int result = this.onlDragDatasetHeadDao.update(onlDragDatasetHead);
        if (result > 0) {
            return Result.OK("\u66f4\u65b0\u6210\u529f\uff01", onlDragDatasetHead);
        }
        return Result.error("\u66f4\u65b0\u5931\u8d25\uff01");
    }

    @Override
    @Transactional(rollbackFor={Exception.class})
    public Result saveDragDatasetHead(OnlDragDatasetHead onlDragDatasetHead, List<OnlDragDatasetItem> onlDragDatasetItemList, List<OnlDragDatasetParam> onlDragDatasetParamList) throws Exception {
        boolean saveSuccess = false;
        try {
            int result = this.onlDragDatasetHeadDao.insert(onlDragDatasetHead);
            if (result > 0) {
                saveSuccess = this.a(onlDragDatasetHead.getId(), onlDragDatasetItemList, onlDragDatasetParamList);
            }
            return saveSuccess ? Result.OK("\u6dfb\u52a0\u6210\u529f\uff01", onlDragDatasetHead) : Result.error("\u6dfb\u52a0\u5931\u8d25\uff01");
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            throw new Exception("\u4fdd\u5b58\u6570\u636e\u96c6\u5931\u8d25");
        }
    }

    @Override
    @Transactional(rollbackFor={Exception.class})
    public Result updateDragDatasetHead(OnlDragDatasetHead onlDragDatasetHead, List<OnlDragDatasetItem> onlDragDatasetItemList, List<OnlDragDatasetParam> onlDragDatasetParamList) throws Exception {
        Result result;
        block9: {
            boolean saveSuccess = false;
            int result2 = this.onlDragDatasetHeadDao.update(onlDragDatasetHead);
            if (result2 > 0) {
                this.onlDragDatasetItemDao.deleteByMainId(onlDragDatasetHead.getId());
                this.onlDragDatasetParamDao.deleteByMainId(onlDragDatasetHead.getId());
                saveSuccess = this.a(onlDragDatasetHead.getId(), onlDragDatasetItemList, onlDragDatasetParamList);
            }
            if (!saveSuccess) break block9;
            Result<OnlDragDatasetHead> result3 = Result.OK("\u66f4\u65b0\u6210\u529f\uff01", onlDragDatasetHead);
            String key = String.format("drag:cache:dataset::%s", onlDragDatasetHead.getId());
            if (this.redisUtil.a(key)) {
                this.redisUtil.a(new String[]{key});
            }
            return result3;
        }
        try {
            result = Result.error("\u66f4\u65b0\u5931\u8d25\uff01");
        }
        catch (Exception e) {
            try {
                a.error(e.getMessage(), (Throwable)e);
                throw new Exception("\u66f4\u65b0\u6570\u636e\u96c6\u5931\u8d25");
            }
            catch (Throwable throwable) {
                String key = String.format("drag:cache:dataset::%s", onlDragDatasetHead.getId());
                if (this.redisUtil.a(key)) {
                    this.redisUtil.a(new String[]{key});
                }
                throw throwable;
            }
        }
        String key = String.format("drag:cache:dataset::%s", onlDragDatasetHead.getId());
        if (this.redisUtil.a(key)) {
            this.redisUtil.a(new String[]{key});
        }
        return result;
    }

    @Override
    @Transactional(rollbackFor={Exception.class})
    public Result delDragDataSetHeadGroup(String id) {
        boolean hasChild = this.a(id);
        if (hasChild) {
            return Result.error("\u5220\u9664\u5931\u8d25,\u8be5\u5206\u7ec4\u4e0b\u5df2\u6709\u6570\u636e\u96c6");
        }
        int result = this.onlDragDatasetHeadDao.deleteById(id);
        if (result > 0) {
            return Result.ok("\u5220\u9664\u6210\u529f");
        }
        return Result.error("\u5220\u9664\u5931\u8d25");
    }

    @Override
    @Transactional(rollbackFor={Exception.class})
    public Result delDragDataSetHead(String id) {
        OnlDragDatasetHead datasetHead = this.onlDragDatasetHeadDao.get(id);
        String dataType = datasetHead.getDataType();
        if ("singleFile".equalsIgnoreCase(dataType) && h.d(this.jmDbService)) {
            String content = datasetHead.getContent();
            String reportId = datasetHead.getDbSource();
            if (h.d((Object)content)) {
                JSONArray fileObjArr = JSONArray.parseArray((String)content);
                for (int i = 0; i < fileObjArr.size(); ++i) {
                    String fileName = JSONObject.parseObject((String)fileObjArr.get(i).toString()).getString("fileName");
                    this.jmDbService.deleteFilesDsFile(reportId, fileName);
                }
            }
        }
        int result = this.onlDragDatasetHeadDao.deleteById(id);
        String key = String.format("drag:cache:dataset::%s", id);
        if (this.redisUtil.a(key)) {
            this.redisUtil.a(new String[]{key});
        }
        if (result > 0) {
            this.onlDragDatasetItemDao.deleteByMainId(id);
            this.onlDragDatasetParamDao.deleteByMainId(id);
            return Result.ok("\u5220\u9664\u6210\u529f");
        }
        return Result.error("\u5220\u9664\u5931\u8d25");
    }

    private boolean a(String headId, List<OnlDragDatasetItem> onlDragDatasetItemList, List<OnlDragDatasetParam> onlDragDatasetParamList) throws Exception {
        boolean result = false;
        try {
            Optional.ofNullable(onlDragDatasetItemList).ifPresent(itemList -> itemList.forEach(entity -> {
                entity.setHeadId(headId);
                entity.setId(null);
                this.onlDragDatasetItemDao.insert((OnlDragDatasetItem)entity);
            }));
            Optional.ofNullable(onlDragDatasetParamList).ifPresent(itemList -> itemList.forEach(entity -> {
                entity.setHeadId(headId);
                entity.setId(null);
                this.onlDragDatasetParamDao.insert((OnlDragDatasetParam)entity);
            }));
            result = true;
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            throw new Exception("\u66f4\u65b0\u6570\u636e\u96c6\u53c2\u6570\u548c\u5b57\u6bb5\u5931\u8d25");
        }
        return result;
    }

    private boolean a(OnlDragDatasetHead datasetHead, Boolean isGroup, Boolean isUpdate) {
        return this.onlDragDatasetHeadDao.count(datasetHead, isGroup, isUpdate) > 0;
    }

    private boolean a(String dataSetHeadId) {
        return this.onlDragDatasetHeadDao.countParent(dataSetHeadId) > 0;
    }

    @Override
    public DragPage<OnlDragDatasetHead> pageList(OnlDragDatasetHead onlDragDatasetHead, Integer pageNo, Integer pageSize) {
        MiniDaoPage<OnlDragDatasetHead> pageList = this.onlDragDatasetHeadDao.getAll(onlDragDatasetHead, pageNo, pageSize);
        DragPage<OnlDragDatasetHead> list = new DragPage<OnlDragDatasetHead>(pageList);
        return list;
    }

    @Override
    @Cacheable(value={"drag:cache:dataset"}, key="#id", condition="#id != null")
    public OnlDragDatasetHeadPage queryById(String id) {
        OnlDragDatasetHeadPage page = new OnlDragDatasetHeadPage();
        OnlDragDatasetHead onlDragDatasetHead = this.onlDragDatasetHeadDao.get(id);
        if (onlDragDatasetHead != null) {
            BeanUtils.copyProperties((Object)onlDragDatasetHead, (Object)page);
            List<OnlDragDatasetItem> onlDragDatasetItems = this.onlDragDatasetItemDao.selectByMainId(id);
            page.setDatasetItemList(onlDragDatasetItems);
            List<OnlDragDatasetParam> onlDragDatasetParams = this.onlDragDatasetParamDao.selectByMainId(id);
            page.setDatasetParamList(onlDragDatasetParams);
        }
        return page;
    }

    @Override
    public OnlDragDatasetHead getById(String id) {
        return this.onlDragDatasetHeadDao.get(id);
    }

    @Override
    public List<OnlDragDatasetHead> getlist(OnlDragDatasetHead onlDragDatasetHead) {
        return this.onlDragDatasetHeadDao.getAll(onlDragDatasetHead);
    }

    @Override
    public List<OnlDragDatasetHead> queryToplist(OnlDragDatasetHead onlDragDatasetHead) {
        return this.onlDragDatasetHeadDao.queryToplist(onlDragDatasetHead);
    }

    @Override
    public Map<String, Object> getChartData(String dbId, String querySql, String dbType) {
        a.debug("========\u62d6\u62fdsql\u67e5\u8be2 \u8fdb\u5165getChartData==========dbId:{},querySql:{}", (Object)dbId, (Object)querySql);
        HashMap<String, Object> result = new HashMap<String, Object>(5);
        a.debug("\u62d6\u62fd\u67e5\u8be2 querySql=>\r\n" + querySql);
        List<Map<String, Object>> pageList = DataSetUtil.f(dbType) ? this.jmNoSqlService.findListByCalcite(dbId, querySql, null) : this.onlDragDynamicDbUtil.a(dbId, querySql, null);
        int maxSize = 1000;
        if (pageList != null && pageList.size() > maxSize) {
            pageList.clear();
            throw new OnlDragException("\u7ebf\u4e0a\u73af\u5883\uff0cSQL\u7ed3\u679c\u96c6\u4e0d\u5141\u8bb8\u8d85\u51fa1000\u6761\u9650\u5236\uff01");
        }
        a.debug("\u62d6\u62fd\u67e5\u8be2 pageList size =>\r\n" + pageList.size());
        result.put("data", pageList);
        return result;
    }

    @Override
    public Map<String, Object> parseSql(String sql, String dbId, Object paramArray) {
        HashMap<String, Object> result = new HashMap<String, Object>(5);
        List<Map<String, Object>> dataList = null;
        HashMap<String, Object> sqlParamsMap = new HashMap<String, Object>();
        sql = h.d(paramArray) ? DataSetUtil.a(sql, null, JSONArray.parseArray((String)paramArray.toString()), sqlParamsMap) : DataSetUtil.a(sql, null, null, sqlParamsMap);
        try {
            k.b(sql);
            boolean dataSourceSafe = this.jmBaseConfig.getFirewall() != null ? this.jmBaseConfig.getFirewall().getDataSourceSafe() : false;
            OnlDragDataSource dbSource = this.onlDragDatasourceDao.get(dbId);
            if (dbSource == null) {
                throw new OnlDragException("\u6570\u636e\u6e90\u4e0d\u5b58\u5728");
            }
            if (DataSetUtil.f(dbSource.getDbType())) {
                dataList = this.jmNoSqlService.findListByCalcite(dbId, sql, new HashMap());
            } else {
                String pageSql = MiniDaoUtil.createPageSql((String)dbSource.getDbUrl(), (String)sql, (int)1, (int)1);
                dataList = this.onlDragDynamicDbUtil.a(dbId, pageSql, sqlParamsMap);
            }
        }
        catch (Exception e) {
            a.warn(e.getMessage(), (Throwable)e);
            if (e instanceof SQLSyntaxErrorException) {
                throw new OnlDragException(e.getMessage());
            }
            if (e instanceof UncategorizedSQLException || e.getMessage().contains("bad SQL grammar")) {
                throw new OnlDragException("SQL\u8bed\u6cd5\u9519\u8bef\uff01\u8bf7\u67e5\u770b\u540e\u53f0\u65e5\u5fd7");
            }
            throw new OnlDragException(e.getMessage());
        }
        if (dataList != null && !dataList.isEmpty()) {
            ArrayList fieldList = new ArrayList();
            Map<String, Object> map = dataList.get(0);
            for (Map.Entry entry : map.entrySet()) {
                String key = (String)entry.getKey();
                LinkedHashMap<String, String> param = new LinkedHashMap<String, String>();
                param.put("fieldName", key);
                param.put("fieldTxt", key);
                param.put("fieldType", "String");
                fieldList.add(param);
            }
            result.put("fieldList", fieldList);
            List<String> paramList = DataSetUtil.b(sql);
            result.put("paramList", paramList);
        }
        return result;
    }

    @Override
    public List<Map<String, Object>> queryFieldByApi(String api, String method, Object paramArray, String token) throws Exception {
        if (h.d(paramArray)) {
            api = DataSetUtil.a(JSON.parseArray((String)String.valueOf(paramArray)), api);
        }
        Map systemParam = this.dragTokenClient.getUserInfo(token);
        if (h.d((Object)api)) {
            String apiBasePath = h.a(this.jmBaseConfig.getApiBasePath(), "");
            api = DataSetUtil.handleApiUrl(api, systemParam, apiBasePath);
            api = DataSetUtil.d(api);
        }
        if (api.contains("token")) {
            String[] split;
            String tokenUrl = api.substring(api.indexOf("token"), api.length());
            for (String str : split = tokenUrl.split("&")) {
                String[] subArr = str.split("=");
                if (subArr.length <= 1 || !subArr[0].equals("token")) continue;
                subArr[1] = subArr[1].replace("'", "").replace("'", "");
                subArr[1] = subArr[1].replaceAll("\"", "");
                if (!h.d((Object)subArr[1])) continue;
                token = subArr[1];
            }
        }
        Object result = this.a(api, method, token);
        ArrayList<Map<String, Object>> list = new ArrayList<Map<String, Object>>();
        if (ObjectUtil.isNotEmpty((Object)result)) {
            JSONArray jsonArray;
            String dataJson = JSON.toJSONString((Object)result, (SerializerFeature[])new SerializerFeature[]{SerializerFeature.WriteMapNullValue});
            LinkedHashMap map = new LinkedHashMap();
            if (result instanceof JSONArray && (jsonArray = (JSONArray)JSON.parse((String)dataJson, (Feature[])new Feature[]{Feature.OrderedField})) != null && !jsonArray.isEmpty()) {
                JSONObject first = jsonArray.getJSONObject(0);
                for (Map.Entry entry : first.entrySet()) {
                    map.put((String)entry.getKey(), entry.getValue());
                }
                list.add(map);
            }
        }
        return DataSetUtil.a(list);
    }

    @Override
    public Map<String, Object> getSqlData(OnlDragDatasetHeadPage dataset, Object params, String token) {
        Map<String, Object> map = null;
        try {
            k.b(dataset.getQuerySql());
        }
        catch (OnlDragException e) {
            throw new OnlDragException(e.getMessage());
        }
        OnlDragDataSource dataSource = this.onlDragDatasourceDao.get(dataset.getDbSource());
        if (dataSource == null) {
            throw new OnlDragException("\u6570\u636e\u6e90\u4e0d\u5b58\u5728");
        }
        Result result = h.g(dataSource.getDbUrl());
        if (!result.isSuccess()) {
            throw new OnlDragException(result.getMessage());
        }
        Map paramMap = this.a(dataset, dataset.getQuerySql(), params);
        String dbSql = this.b(dataset, paramMap, token);
        try {
            Integer total = null;
            if (!CollectionUtils.isEmpty((Map)paramMap) && paramMap.containsKey("pageNo")) {
                Map queryCount;
                Integer pageNo = h.a(paramMap.get("pageNo"), 1);
                Integer pageSize = h.a(paramMap.get("pageSize"), 10);
                String countSql = org.jeecg.modules.drag.util.a.a.e(dbSql);
                if (org.jeecg.modules.drag.util.a.a.c(dataSource.getDbUrl()) && !countSql.toUpperCase().contains("CONVERT")) {
                    countSql = MiniDaoUtil.removeOrderBy((String)countSql);
                }
                if (!CollectionUtils.isEmpty((Map)(queryCount = DataSetUtil.f(dataSource.getDbType()) ? (Map)this.jmNoSqlService.findOneByCalcite(dataSource.getId(), countSql, null) : (Map)this.onlDragDynamicDbUtil.b(dataSource.getId(), countSql, null))) && queryCount.containsKey("total")) {
                    total = h.a(queryCount.get("total"), 0);
                }
                dbSql = MiniDaoUtil.createPageSql((String)dataSource.getDbUrl(), (String)dbSql, (int)pageNo, (int)pageSize);
            }
            map = this.getChartData(dataSource.getId(), dbSql, dataSource.getDbType());
            map.put("total", total);
            this.b(dataset, map);
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            throw new OnlDragException("SQL\u6267\u884c\u5931\u8d25\uff01=> " + e.getMessage());
        }
        return map;
    }

    private String b(OnlDragDatasetHeadPage dataset, Map<String, Object> paramMap, String token) {
        String baseSql = this.a(dataset, paramMap, token);
        k.b(baseSql);
        return baseSql;
    }

    private String a(String sql, String fieldConditionString) {
        if (org.apache.commons.lang3.StringUtils.isNotBlank((CharSequence)fieldConditionString)) {
            sql = "select * from (" + (String)sql + ") jimu_onl_drag_temp  where " + fieldConditionString;
        }
        return sql;
    }

    private String a(OnlDragDatasetHeadPage dataset, Map<String, Object> paramMap) {
        String fieldConditionString = null;
        if (!CollectionUtils.isEmpty(paramMap)) {
            StringBuffer conditionSql = new StringBuffer();
            fieldConditionString = org.jeecg.modules.drag.util.a.a.a(paramMap, dataset.getDatasetParamList(), conditionSql);
        }
        return fieldConditionString;
    }

    @Override
    public Map<String, Object> getApiData(OnlDragDatasetHeadPage dataset, Object params, String token) {
        HashMap<String, Object> map = new HashMap<String, Object>(5);
        try {
            String apiUrl = dataset.getQuerySql();
            Map systemParam = this.dragTokenClient.getUserInfo(token);
            if (h.d((Object)apiUrl)) {
                String apiBasePath = h.a(this.jmBaseConfig.getApiBasePath(), "");
                apiUrl = h.a(apiUrl, params);
                apiUrl = DataSetUtil.handleApiUrl(apiUrl, systemParam, apiBasePath);
                apiUrl = DataSetUtil.d(apiUrl);
            }
            Map paramMap = this.a(dataset, apiUrl, params);
            apiUrl = DataSetUtil.b(apiUrl, paramMap);
            String process = org.jeecg.modules.drag.util.b.a.a(apiUrl, paramMap);
            process = process.replace("'", "");
            String obj = "";
            String apiMethod = dataset.getApiMethod();
            obj = h.c((Object)apiMethod) || "get".equals(apiMethod) ? DataSetUtil.b(process, token) : DataSetUtil.a(process, token, null);
            if (h.d((Object)obj)) {
                JSONArray result = null;
                if (org.jeecg.modules.drag.util.a.e(obj)) {
                    String dataStr;
                    JSONObject jsonObj = (JSONObject)JSON.parse((String)obj);
                    if (jsonObj.containsKey((Object)"result")) {
                        String resultStr = jsonObj.getString("result");
                        if (org.jeecg.modules.drag.util.a.e(resultStr)) {
                            JSONObject resultJsonObj = jsonObj.getJSONObject("result");
                            if (resultJsonObj.containsKey((Object)"records")) {
                                result = resultJsonObj.getJSONArray("records");
                            }
                        } else if (org.jeecg.modules.drag.util.a.d(resultStr)) {
                            result = (JSONArray)JSON.parse((String)resultStr, (Feature[])new Feature[]{Feature.OrderedField});
                        }
                    } else if (jsonObj.containsKey((Object)"data") && org.jeecg.modules.drag.util.a.d(dataStr = jsonObj.getString("data"))) {
                        result = (JSONArray)JSON.parse((String)dataStr, (Feature[])new Feature[]{Feature.OrderedField});
                    }
                } else if (org.jeecg.modules.drag.util.a.d(obj)) {
                    result = JSONArray.parseArray((String)obj);
                }
                map.put("data", result);
            }
            this.b(dataset, map);
            return map;
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            throw new OnlDragException("json\u89e3\u6790\u5931\u8d25 ");
        }
    }

    @Override
    public Map<String, Object> getMapDataByCode(String code, String name) {
        Object mapData;
        HashMap<String, Object> result = new HashMap<String, Object>(5);
        String suffix = "";
        int length = 6;
        String districtCode = "00";
        List<String> specialAreas = Arrays.asList("1101", "1201", "3101", "5001");
        if (specialAreas.contains(code)) {
            code = ((String)code).substring(0, ((String)code).length() - 1) + "0";
        }
        if (((String)code).length() < length) {
            code = org.apache.commons.lang3.StringUtils.rightPad((String)code, (int)6, (String)"0");
        }
        if (((String)code).lastIndexOf(districtCode) != -1) {
            suffix = "_full";
        }
        if (ObjectUtil.isEmpty((Object)(mapData = this.redisUtil.b("https://geo.datav.aliyun.com/areas_v3/bound/geojson?code={}{}" + (String)code)))) {
            mapData = this.onlDragDatasetHeadDao.getMapDataByCode((String)code);
        }
        if (ObjectUtil.isEmpty((Object)mapData)) {
            try {
                ResponseEntity<String> response = j.a(StrFormatter.format((String)"https://geo.datav.aliyun.com/areas_v3/bound/geojson?code={}{}", (Object[])new Object[]{code, suffix}), String.class);
                mapData = response.getBody();
                if (ObjectUtil.isNotEmpty((Object)mapData)) {
                    this.redisUtil.a("https://geo.datav.aliyun.com/areas_v3/bound/geojson?code={}{}" + (String)code, mapData);
                    JimuDragMap jimuDragMap = new JimuDragMap();
                    jimuDragMap.setLabel(name);
                    jimuDragMap.setName((String)code);
                    jimuDragMap.setData(mapData.toString());
                    jimuDragMap.setDelFlag("0");
                    this.jimuDragMapDao.insert(jimuDragMap);
                }
            }
            catch (Exception e) {
                a.error(e.getMessage(), (Throwable)e);
            }
        }
        result.put("mapData", mapData);
        return result;
    }

    @Override
    public Map<String, Object> getJsonData(OnlDragDatasetHeadPage dataset) {
        HashMap<String, Object> map = new HashMap<String, Object>(5);
        try {
            JSONArray jsonArray = (JSONArray)JSON.parse((String)dataset.getQuerySql(), (Feature[])new Feature[]{Feature.OrderedField});
            map.put("data", jsonArray);
            this.b(dataset, map);
            return map;
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            throw new OnlDragException("json\u89e3\u6790\u5931\u8d25 ");
        }
    }

    @Override
    public Map<String, Object> getTotalData(String tableName, String compName, JSONObject condition, JSONObject config, OnlDragLoginUserVo onlDragLoginUserVo, Boolean isView) throws Exception {
        String formType = config.getString("formType");
        Map<String, Object> map = "design".equalsIgnoreCase(formType) ? null : this.onlDragSqlService.querySqlData(tableName, compName, condition, config, isView);
        return map;
    }

    @Override
    public Map<String, Object> getTableTotalData(String tableName, String compName, JSONObject condition, JSONObject config, OnlDragLoginUserVo onlDragLoginUserVo, Boolean isView) {
        Map<String, Object> map = null;
        String formType = config.getString("formType");
        if (!"design".equalsIgnoreCase(formType)) {
            map = this.onlDragSqlService.getTableTotalData(tableName, condition, config, isView);
        }
        JSONObject sorts = condition.getJSONObject("sorts");
        if (h.d(sorts)) {
            List<Map<String, Object>> rawData = (List<Map<String, Object>>)map.get("rawData");
            rawData = org.jeecg.modules.drag.util.a.a(rawData, config, sorts);
            map.put("rawData", rawData);
        }
        return map;
    }

    @Override
    public Integer count(OnlDragDatasetHead onlDragDatasetHead) {
        return this.onlDragDatasetHeadDao.count(onlDragDatasetHead, false, false);
    }

    @Override
    public Map<String, Object> parseFileSql(OnlDragDatasetVo datasetVo) {
        HashMap<String, Object> result = new HashMap<String, Object>(5);
        List dataList = null;
        String sql = datasetVo.getSql();
        String reportID = datasetVo.getDbCode();
        OnlDragDataSource dataSource = this.onlDragDatasourceDao.getByReportId(reportID);
        if (dataSource == null) {
            throw new OnlDragException("\u6570\u636e\u6e90\u4e0d\u5b58\u5728");
        }
        String paramArray = datasetVo.getParamArray();
        HashMap<String, Object> sqlParamsMap = new HashMap<String, Object>();
        sql = h.d((Object)paramArray) ? DataSetUtil.a(sql, null, JSONArray.parseArray((String)paramArray), sqlParamsMap) : DataSetUtil.a(sql, null, null, sqlParamsMap);
        try {
            if (h.d(this.jmNoSqlService)) {
                dataList = this.jmNoSqlService.findListByCalcite(dataSource.getId(), sql, new HashMap());
            }
        }
        catch (Exception e) {
            a.warn(e.getMessage(), (Throwable)e);
            if (e instanceof SQLSyntaxErrorException) {
                throw new OnlDragException(e.getMessage());
            }
            if (e instanceof UncategorizedSQLException || e.getMessage().contains("bad SQL grammar")) {
                throw new OnlDragException("SQL\u8bed\u6cd5\u9519\u8bef\uff01\u8bf7\u67e5\u770b\u540e\u53f0\u65e5\u5fd7");
            }
            throw new OnlDragException(e.getMessage());
        }
        if (dataList != null && !dataList.isEmpty()) {
            ArrayList fieldList = new ArrayList();
            Map map = (Map)dataList.get(0);
            for (Map.Entry entry : map.entrySet()) {
                String key = (String)entry.getKey();
                LinkedHashMap<String, String> param = new LinkedHashMap<String, String>();
                param.put("fieldName", key);
                param.put("fieldTxt", key);
                param.put("fieldType", "String");
                fieldList.add(param);
            }
            result.put("fieldList", fieldList);
            List<String> paramList = DataSetUtil.b(sql);
            result.put("paramList", paramList);
        }
        return result;
    }

    @Override
    public Map<String, Object> getFileData(OnlDragDatasetHeadPage dataset, Object params, JSONArray dataMapping, String token) {
        OnlDragDataSource dataSource = this.onlDragDatasourceDao.getByReportId(dataset.getDbSource());
        if (dataSource == null) {
            throw new OnlDragException("\u6570\u636e\u6e90\u4e0d\u5b58\u5728");
        }
        Map paramMap = this.a(dataset, dataset.getQuerySql(), params);
        String dbSql = this.b(dataset, paramMap, token);
        String dataType = dataset.getDataType();
        if ("singleFile".equals(dataType)) {
            dbSql = org.jeecg.modules.drag.util.a.a.a(dbSql, dataset, dataMapping);
        }
        Integer total = null;
        if (!CollectionUtils.isEmpty((Map)paramMap) && paramMap.containsKey("pageNo")) {
            Integer pageNo = h.a(paramMap.get("pageNo"), 1);
            Integer pageSize = h.a(paramMap.get("pageSize"), 10);
            String countSql = org.jeecg.modules.drag.util.a.a.e(dbSql);
            Map queryCount = (Map)this.jmNoSqlService.findOneByCalcite(dataSource.getId(), countSql, new HashMap());
            if (!CollectionUtils.isEmpty((Map)queryCount) && queryCount.containsKey("total")) {
                total = h.a(queryCount.get("total"), 0);
            }
            dbSql = MiniDaoUtil.createPageSql((String)dataSource.getDbUrl(), (String)dbSql, (int)pageNo, (int)pageSize);
        }
        HashMap<String, Object> map = new HashMap<String, Object>();
        try {
            if (h.d(this.jmNoSqlService)) {
                List pageList = this.jmNoSqlService.findListByCalcite(dataSource.getId(), dbSql, new HashMap());
                int maxSize = 1000;
                if (pageList != null && pageList.size() > maxSize) {
                    pageList.clear();
                    throw new OnlDragException("\u7ebf\u4e0a\u73af\u5883\uff0cSQL\u7ed3\u679c\u96c6\u4e0d\u5141\u8bb8\u8d85\u51fa1000\u6761\u9650\u5236\uff01");
                }
                a.debug("\u62d6\u62fd\u67e5\u8be2 pageList size =>\r\n" + pageList.size());
                map.put("data", pageList);
                map.put("total", total);
            }
            this.b(dataset, map);
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            throw new OnlDragException("SQL\u6267\u884c\u5931\u8d25\uff01=> " + e.getMessage());
        }
        return map;
    }

    @Override
    public List<OnlDragDatasetHead> getByDbId(String dbId) {
        return this.onlDragDatasetHeadDao.getByDbId(dbId);
    }

    @Override
    public OnlDragDatasetHead getDbSetByCodeAndDb(String code, String dbSource) {
        return this.onlDragDatasetHeadDao.getDbSetByFileName(code, dbSource);
    }

    @Override
    public Map<String, List<DragDictModel>> getManyDictItems(List<String> dictCodes) {
        Map<String, List<DragDictModel>> manyDictItems = null;
        try {
            if (h.d(dictCodes)) {
                for (String dictCode : dictCodes) {
                    k.b(dictCode);
                    k.e(dictCode);
                }
                Map dictItems = this.reportDictService.getManyDictItems(dictCodes);
                manyDictItems = this.onlDragExternalService.getManyDictItems(dictCodes, null);
                if (h.c(manyDictItems) && h.d(dictItems)) {
                    manyDictItems = new HashMap<String, List<DragDictModel>>();
                    for (Map.Entry entry : dictItems.entrySet()) {
                        String key = (String)entry.getKey();
                        List jmList = (List)entry.getValue();
                        List dragList = jmList.stream().map(this::a).collect(Collectors.toList());
                        manyDictItems.put(key, dragList);
                    }
                } else {
                    a.warn("\u79ef\u6728\u5b57\u5178\u548c\u7528\u6237\u5b57\u5178\u5b58\u5728\u51b2\u7a81\uff0c\u4ee5\u7528\u6237\u81ea\u5b9a\u4e49\u7684\u5b57\u5178\u4f18\u5148dictCodes\uff1a{}", dictCodes);
                }
            }
        }
        catch (Exception e) {
            a.warn(e.getMessage(), (Throwable)e);
        }
        return manyDictItems;
    }

    @Override
    public Map<String, Object> getTotalDataByCompId(JSONObject paramJson, OnlDragLoginUserVo onlDragLoginUserVo) throws Exception {
        Map<String, Object> list = null;
        String compName = paramJson.getString("compName");
        String compId = paramJson.getString("compId");
        JSONObject condition = (JSONObject)JSONObject.toJSON((Object)paramJson.get((Object)"condition"));
        OnlDragPageComp onlDragPageComp = this.onlDragPageCompDao.get(compId);
        String configStr = onlDragPageComp.getConfig();
        if (h.d((Object)configStr) && org.jeecg.modules.drag.util.a.e(configStr)) {
            JSONObject compConfig = JSONObject.parseObject((String)configStr);
            String tableName = compConfig.getString("tableName");
            JSONObject config = org.jeecg.modules.drag.util.a.a.a(compConfig, paramJson);
            list = "JPivotTable".equals(compName) ? this.getTableTotalData(tableName, compName, condition, config, onlDragLoginUserVo, true) : this.getTotalData(tableName, compName, condition, config, onlDragLoginUserVo, true);
        }
        return list;
    }

    @Override
    @Transactional(rollbackFor={Exception.class})
    public Result copyHead(OnlDragDatasetHead sourceOnlDragDatasetHead) throws Exception {
        OnlDragDatasetHead onlDragDatasetHead = new OnlDragDatasetHead();
        String dataSetId = sourceOnlDragDatasetHead.getId();
        if (h.d(sourceOnlDragDatasetHead)) {
            List<OnlDragDatasetItem> onlDragDatasetItemList = this.onlDragDatasetItemDao.selectByMainId(dataSetId);
            List<OnlDragDatasetParam> onlDragDatasetParamList = this.onlDragDatasetParamDao.selectByMainId(dataSetId);
            BeanUtils.copyProperties((Object)sourceOnlDragDatasetHead, (Object)onlDragDatasetHead, (String[])new String[]{"id"});
            String copyName = org.jeecg.modules.drag.util.a.f(onlDragDatasetHead.getName());
            onlDragDatasetHead.setName(copyName);
            onlDragDatasetHead.setCreateTime(new Date());
            boolean saveSuccess = false;
            int result = this.onlDragDatasetHeadDao.insert(onlDragDatasetHead);
            if (result > 0) {
                saveSuccess = this.a(onlDragDatasetHead.getId(), onlDragDatasetItemList, onlDragDatasetParamList);
            }
            return saveSuccess ? Result.OK("\u590d\u5236\u6210\u529f\uff01", onlDragDatasetHead) : Result.error("\u590d\u5236\u5931\u8d25\uff01");
        }
        a.warn("Source dataset head not found for id: {}", (Object)dataSetId);
        return Result.error("\u590d\u5236\u5931\u8d25\uff01");
    }

    private DragDictModel a(JmDictModel jmModel) {
        return new DragDictModel(jmModel.getValue(), jmModel.getText());
    }

    @Override
    public Map<String, Object> getRawTableData(String tableName, JSONObject config, JSONArray condition) {
        String formType = config.getString("formType");
        Map<String, Object> map = formType.equalsIgnoreCase("design") ? null : this.onlDragSqlService.getRawTableData(tableName, config, condition);
        return map;
    }

    private Map<String, Object> b(OnlDragDatasetHeadPage dataset, Map<String, Object> map) {
        HashMap<String, Object> dictMaps = new HashMap<String, Object>(5);
        List<OnlDragDatasetItem> datasetItemList = dataset.getDatasetItemList();
        if (!CollectionUtils.isEmpty(datasetItemList)) {
            List oddtList = datasetItemList.stream().filter(item -> org.apache.commons.lang3.StringUtils.isNotBlank((CharSequence)item.getDictCode())).collect(Collectors.toList());
            for (int i = 0; i < oddtList.size(); ++i) {
                OnlDragDatasetItem onlDragDatasetItem = (OnlDragDatasetItem)oddtList.get(i);
                String dictTable = onlDragDatasetItem.getDictTable();
                String dictCode = onlDragDatasetItem.getDictCode();
                String dictText = onlDragDatasetItem.getDictText();
                List<DragDictModel> dictItems = null;
                if (org.apache.commons.lang3.StringUtils.isNotBlank((CharSequence)dictTable) && org.apache.commons.lang3.StringUtils.isNotBlank((CharSequence)dictText)) {
                    dictItems = this.onlDragExternalService.getTableDictItems(dictTable, dictText, dictCode);
                } else {
                    List dictItemsList = this.reportDictService.queryDictItemsByCode(dictCode);
                    dictItems = this.onlDragExternalService.getDictItems(dictCode);
                    if (h.c(dictItems) && h.d(dictItemsList)) {
                        dictItems = new ArrayList<DragDictModel>();
                        for (int j2 = 0; j2 < dictItemsList.size(); ++j2) {
                            DragDictModel dictModel = new DragDictModel();
                            BeanUtils.copyProperties(dictItemsList.get(j2), (Object)dictModel);
                            dictItems.add(dictModel);
                        }
                    } else {
                        a.warn("\u79ef\u6728\u5b57\u5178\u548c\u7528\u6237\u5b57\u5178\u5b58\u5728\u51b2\u7a81\uff0c\u4ee5\u7528\u6237\u81ea\u5b9a\u4e49\u7684\u5b57\u5178\u4f18\u5148dictCode\uff1a{}", (Object)dictCode);
                    }
                }
                if (dictMaps.get(dictCode) != null) continue;
                dictMaps.put(onlDragDatasetItem.getFieldName(), dictItems);
            }
        }
        map.put("dictOptions", dictMaps);
        return dictMaps;
    }

    public Object a(String api, String method, String token) throws Exception {
        Map systemParam = this.dragTokenClient.getUserInfo(token);
        api = DataSetUtil.handleApiUrl(api, systemParam, "");
        if ((api = DataSetUtil.d(api)).contains("'")) {
            api = api.replace("'", "");
        }
        String result = null;
        try {
            if ("get".equals(method)) {
                result = DataSetUtil.b(api, token);
            } else {
                JSONObject paramJson = DataSetUtil.c(api);
                result = DataSetUtil.a(api, token, paramJson);
            }
            JSONArray jsonArray = null;
            if (ObjectUtils.isNotEmpty((Object)result)) {
                if (org.jeecg.modules.drag.util.a.e(result)) {
                    JSONObject jsonObj = (JSONObject)JSON.parse((String)result);
                    if (jsonObj.containsKey((Object)"fail")) {
                        throw new OnlDragException(jsonObj.getString("message"));
                    }
                    if (jsonObj.containsKey((Object)"result")) {
                        String resultStr = jsonObj.getString("result");
                        if (org.jeecg.modules.drag.util.a.e(resultStr)) {
                            JSONObject resultJsonObj = jsonObj.getJSONObject("result");
                            if (resultJsonObj.containsKey((Object)"records")) {
                                jsonArray = resultJsonObj.getJSONArray("records");
                            }
                        } else if (org.jeecg.modules.drag.util.a.d(resultStr)) {
                            jsonArray = (JSONArray)JSON.parse((String)resultStr, (Feature[])new Feature[]{Feature.OrderedField});
                        }
                    } else if (jsonObj.containsKey((Object)"data")) {
                        String dataStr = jsonObj.getString("data");
                        String errmsg = jsonObj.getString("errmsg");
                        if (org.jeecg.modules.drag.util.a.d(dataStr)) {
                            jsonArray = (JSONArray)JSON.parse((String)dataStr, (Feature[])new Feature[]{Feature.OrderedField});
                        } else if (h.d((Object)errmsg)) {
                            throw new OnlDragException(errmsg);
                        }
                    }
                } else if (org.jeecg.modules.drag.util.a.d(result)) {
                    jsonArray = (JSONArray)JSON.parse((String)result, (Feature[])new Feature[]{Feature.OrderedField});
                }
            }
            return jsonArray;
        }
        catch (ResourceAccessException e) {
            a.warn("\u8fde\u63a5\u8d85\u65f6:" + e.getMessage());
            throw new OnlDragException("api\u8fde\u63a5\u8d85\u65f6\uff0c\u8bf7\u91cd\u8bd5\uff01");
        }
        catch (Exception e) {
            a.warn("\u8bf7\u6c42\u5f02\u5e38:" + e.getMessage());
            throw new Exception("\u8bf7\u6c42\u5f02\u5e38:" + e.getMessage());
        }
    }

    public Map a(OnlDragDatasetHeadPage dataset, String apiUrl, Object params) {
        Map<String, Object> paramMap = new HashMap<String, String>(5);
        List<OnlDragDatasetParam> list = this.onlDragDatasetParamDao.selectByMainId(dataset.getId());
        for (OnlDragDatasetParam dbParam : list) {
            if (apiUrl.indexOf(dbParam.getParamName()) <= 0) continue;
            paramMap.put(dbParam.getParamName(), dbParam.getParamValue());
        }
        Map linkParamMap = (Map)JSONObject.parseObject((String)JSON.toJSONString((Object)params), Map.class);
        if (linkParamMap != null && linkParamMap.size() > 0) {
            Stream concat = Stream.concat(paramMap.entrySet().stream(), linkParamMap.entrySet().stream());
            paramMap = concat.collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue, (value1, value2) -> StringUtils.isNotBlank((String)value2.toString()) ? value2 : value1));
        }
        return paramMap;
    }

    public String a(OnlDragDatasetHeadPage dataset, Map map, String token) {
        String sql = dataset.getQuerySql();
        sql = DataSetUtil.e(sql);
        Map systemParam = this.dragTokenClient.getUserInfo(token);
        sql = DataSetUtil.a(sql, systemParam);
        HashMap<String, Object> paramMap = new HashMap<String, Object>(5);
        for (Object key : map.keySet()) {
            String value = map.get(key).toString();
            if (h.c((Object)value)) {
                value = "";
            }
            value = DataSetUtil.c(value, null);
            paramMap.put(key.toString(), value);
        }
        sql = org.jeecg.modules.drag.util.b.a.a(sql, paramMap);
        return sql;
    }
}
