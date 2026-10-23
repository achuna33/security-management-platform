/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  com.alibaba.druid.support.json.JSONUtils
 *  com.alibaba.fastjson.JSON
 *  com.alibaba.fastjson.JSONArray
 *  com.alibaba.fastjson.JSONObject
 *  com.alibaba.fastjson.TypeReference
 *  com.google.common.cache.Cache
 *  com.google.common.cache.CacheBuilder
 *  jakarta.servlet.http.HttpServletRequest
 *  lombok.Generated
 *  org.apache.commons.io.FilenameUtils
 *  org.apache.commons.lang3.StringUtils
 *  org.apache.poi.hssf.usermodel.HSSFCell
 *  org.apache.poi.hssf.usermodel.HSSFCellStyle
 *  org.apache.poi.hssf.usermodel.HSSFFont
 *  org.apache.poi.hssf.usermodel.HSSFWorkbook
 *  org.apache.poi.hssf.util.HSSFColor
 *  org.apache.poi.ss.usermodel.BorderStyle
 *  org.apache.poi.ss.usermodel.Cell
 *  org.apache.poi.ss.usermodel.CellType
 *  org.apache.poi.ss.usermodel.DateUtil
 *  org.apache.poi.ss.usermodel.HorizontalAlignment
 *  org.apache.poi.ss.usermodel.Row
 *  org.apache.poi.ss.usermodel.Sheet
 *  org.apache.poi.ss.usermodel.Workbook
 *  org.apache.poi.ss.usermodel.WorkbookFactory
 *  org.apache.poi.ss.util.CellRangeAddress
 *  org.apache.poi.xssf.usermodel.XSSFCell
 *  org.apache.poi.xssf.usermodel.XSSFCellStyle
 *  org.apache.poi.xssf.usermodel.XSSFColor
 *  org.apache.poi.xssf.usermodel.XSSFFont
 *  org.jeecgframework.minidao.pojo.MiniDaoPage
 *  org.jeecgframework.minidao.sqlparser.impl.SimpleSqlProcessor
 *  org.jeecgframework.minidao.util.MiniDaoUtil
 *  org.jeecgframework.minidao.util.SnowflakeIdWorker
 *  org.jetbrains.annotations.NotNull
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.beans.BeanUtils
 *  org.springframework.beans.factory.annotation.Autowired
 *  org.springframework.context.annotation.Lazy
 *  org.springframework.core.io.ClassPathResource
 *  org.springframework.stereotype.Service
 *  org.springframework.transaction.annotation.Transactional
 *  org.springframework.util.CollectionUtils
 *  org.springframework.util.FileCopyUtils
 *  org.springframework.web.client.ResourceAccessException
 *  org.springframework.web.multipart.MultipartFile
 *  org.springframework.web.util.UriUtils
 */
package org.jeecg.modules.jmreport.desreport.service.a;

import com.alibaba.druid.support.json.JSONUtils;
import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.alibaba.fastjson.TypeReference;
import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import jakarta.servlet.http.HttpServletRequest;
import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.Serializable;
import java.io.UnsupportedEncodingException;
import java.lang.invoke.CallSite;
import java.math.BigDecimal;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.PropertyResourceBundle;
import java.util.Random;
import java.util.ResourceBundle;
import java.util.Set;
import java.util.Stack;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import lombok.Generated;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.lang3.StringUtils;
import org.apache.poi.hssf.usermodel.HSSFCell;
import org.apache.poi.hssf.usermodel.HSSFCellStyle;
import org.apache.poi.hssf.usermodel.HSSFFont;
import org.apache.poi.hssf.usermodel.HSSFWorkbook;
import org.apache.poi.hssf.util.HSSFColor;
import org.apache.poi.ss.usermodel.BorderStyle;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.CellType;
import org.apache.poi.ss.usermodel.DateUtil;
import org.apache.poi.ss.usermodel.HorizontalAlignment;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.ss.usermodel.WorkbookFactory;
import org.apache.poi.ss.util.CellRangeAddress;
import org.apache.poi.xssf.usermodel.XSSFCell;
import org.apache.poi.xssf.usermodel.XSSFCellStyle;
import org.apache.poi.xssf.usermodel.XSSFColor;
import org.apache.poi.xssf.usermodel.XSSFFont;
import org.jeecg.modules.jmreport.api.data.IDataSetFactory;
import org.jeecg.modules.jmreport.common.constant.JmConst;
import org.jeecg.modules.jmreport.common.expetion.JimuReportException;
import org.jeecg.modules.jmreport.common.util.DateUtils;
import org.jeecg.modules.jmreport.common.util.JimuSpringContextUtils;
import org.jeecg.modules.jmreport.common.util.OkConvertUtils;
import org.jeecg.modules.jmreport.common.util.SqlInjectionUtil;
import org.jeecg.modules.jmreport.common.util.e;
import org.jeecg.modules.jmreport.common.util.g;
import org.jeecg.modules.jmreport.common.vo.JmDictModel;
import org.jeecg.modules.jmreport.common.vo.Result;
import org.jeecg.modules.jmreport.config.JmReportBaseConfig;
import org.jeecg.modules.jmreport.config.client.JmReportTokenClient;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportCategoryDao;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportDao;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportDataSourceDao;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportDbDao;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportDbFieldDao;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportDbParamDao;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportLinkDao;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportShareDao;
import org.jeecg.modules.jmreport.desreport.entity.JimuReport;
import org.jeecg.modules.jmreport.desreport.entity.JimuReportCategory;
import org.jeecg.modules.jmreport.desreport.entity.JimuReportDict;
import org.jeecg.modules.jmreport.desreport.entity.JimuReportDictItem;
import org.jeecg.modules.jmreport.desreport.entity.JimuReportLink;
import org.jeecg.modules.jmreport.desreport.entity.JmReportDataSource;
import org.jeecg.modules.jmreport.desreport.entity.JmReportDb;
import org.jeecg.modules.jmreport.desreport.entity.JmReportDbField;
import org.jeecg.modules.jmreport.desreport.entity.JmReportDbParam;
import org.jeecg.modules.jmreport.desreport.express.ExpressUtil;
import org.jeecg.modules.jmreport.desreport.model.JmExpBacker;
import org.jeecg.modules.jmreport.desreport.model.JmExpression;
import org.jeecg.modules.jmreport.desreport.model.JmPage;
import org.jeecg.modules.jmreport.desreport.model.MergedResult;
import org.jeecg.modules.jmreport.desreport.model.QueryVO;
import org.jeecg.modules.jmreport.desreport.model.RenderInfo;
import org.jeecg.modules.jmreport.desreport.model.ReportDbInfo;
import org.jeecg.modules.jmreport.desreport.render.a.a.c;
import org.jeecg.modules.jmreport.desreport.render.b.d;
import org.jeecg.modules.jmreport.desreport.render.handler.convert.ApiDataConvertAdapter;
import org.jeecg.modules.jmreport.desreport.render.utils.FreeMarkerUtils;
import org.jeecg.modules.jmreport.desreport.render.utils.RegexMatches;
import org.jeecg.modules.jmreport.desreport.render.utils.RenderUtil;
import org.jeecg.modules.jmreport.desreport.render.utils.ReportUtil;
import org.jeecg.modules.jmreport.desreport.service.IJimuReportDictItemService;
import org.jeecg.modules.jmreport.desreport.service.IJimuReportDictService;
import org.jeecg.modules.jmreport.desreport.service.IJimuReportService;
import org.jeecg.modules.jmreport.desreport.service.IJmReportDbFieldService;
import org.jeecg.modules.jmreport.desreport.service.IJmReportDbSourceService;
import org.jeecg.modules.jmreport.desreport.service.IJmreportNoSqlService;
import org.jeecg.modules.jmreport.desreport.util.h;
import org.jeecg.modules.jmreport.desreport.util.i;
import org.jeecg.modules.jmreport.desreport.util.j;
import org.jeecg.modules.jmreport.desreport.util.k;
import org.jeecg.modules.jmreport.desreport.util.l;
import org.jeecg.modules.jmreport.desreport.util.m;
import org.jeecg.modules.jmreport.desreport.util.o;
import org.jeecg.modules.jmreport.desreport.util.t;
import org.jeecg.modules.jmreport.desreport.util.testdata.GenerateTestDataEnum;
import org.jeecg.modules.jmreport.desreport.util.testdata.a;
import org.jeecg.modules.jmreport.dyndb.JmreportDataSourceCachePool;
import org.jeecg.modules.jmreport.dyndb.util.b;
import org.jeecg.modules.jmreport.dyndb.vo.JmreportDynamicDataSourceVo;
import org.jeecgframework.minidao.pojo.MiniDaoPage;
import org.jeecgframework.minidao.sqlparser.impl.SimpleSqlProcessor;
import org.jeecgframework.minidao.util.MiniDaoUtil;
import org.jeecgframework.minidao.util.SnowflakeIdWorker;
import org.jetbrains.annotations.NotNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.BeanUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.CollectionUtils;
import org.springframework.util.FileCopyUtils;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.util.UriUtils;

@Service(value="jimuReportServiceImpl")
public class f
implements IJimuReportService {
    @Generated
    private static final Logger a = LoggerFactory.getLogger(f.class);
    private static final String b = "temp_";
    @Autowired
    private IJmReportDbSourceService jmReportDbSourceService;
    @Autowired
    private JimuReportDbDao reportDbDao;
    @Autowired
    private JimuReportDataSourceDao jimuReportDataSourceDao;
    @Autowired
    private JimuReportDbParamDao dbParamDao;
    @Autowired
    private JimuReportDao reportDao;
    @Autowired
    private JimuReportDbFieldDao dbFieldDao;
    @Autowired
    private JimuReportShareDao jimuReportShareDao;
    @Autowired
    private org.jeecg.modules.jmreport.dyndb.a jmreportDynamicDbUtil;
    @Autowired
    private IJimuReportDictService dictService;
    @Autowired
    private IJimuReportDictItemService jimuDictItemService;
    @Autowired
    private IJmReportDbFieldService jmReportDbFieldService;
    @Autowired
    private JmReportTokenClient jimuTokenClient;
    @Autowired
    private JimuReportLinkDao jimuReportLinkDao;
    @Autowired
    Map<String, org.jeecg.modules.jmreport.desreport.render.handler.a> renderHandlerMap;
    @Autowired
    private JmReportBaseConfig jmBaseConfig;
    @Lazy
    @Autowired(required=false)
    private IJmreportNoSqlService jmreportNoSqlService;
    @Autowired
    private JimuReportCategoryDao jimuReportCategoryDao;
    private static final Cache<String, Long> c = CacheBuilder.newBuilder().expireAfterWrite(5L, TimeUnit.MINUTES).build();
    private static final ThreadLocal<Map<String, String>> d = new ThreadLocal();
    private static final String e = "jeecg_rp_temp";
    private static int f = 0;
    private static boolean g = false;
    private static boolean h = false;
    private static boolean i = false;
    private static boolean j = false;
    private static boolean k = false;
    private static boolean l = false;

    @Override
    public String getReportConfigSqlString(String id) {
        StringBuffer sb = new StringBuffer();
        JimuReport report = this.reportDao.get(id);
        String reportSql = org.jeecg.modules.jmreport.desreport.util.i.a(report, JimuReport.class, "jimu_report", null);
        sb.append(reportSql);
        List<JmReportDb> dbList = this.reportDbDao.selectList(id);
        if (dbList != null && dbList.size() > 0) {
            Map<String, String> jmReportDbMap = org.jeecg.modules.jmreport.desreport.util.i.a(JmReportDb.class);
            for (JmReportDb db : dbList) {
                List<JmReportDbParam> dbParamList;
                String dbSql = org.jeecg.modules.jmreport.desreport.util.i.a(db, JmReportDb.class, "jimu_report_db", jmReportDbMap);
                sb.append(dbSql);
                List<JmReportDbField> dbFieldList = this.dbFieldDao.listByDbId(db.getId());
                if (dbFieldList != null && dbFieldList.size() > 0) {
                    Map<String, String> jmReportDbFieldMap = org.jeecg.modules.jmreport.desreport.util.i.a(JmReportDbField.class);
                    for (JmReportDbField dbField : dbFieldList) {
                        String dbFieldSql = org.jeecg.modules.jmreport.desreport.util.i.a(dbField, JmReportDbField.class, "jimu_report_db_field", jmReportDbFieldMap);
                        sb.append(dbFieldSql);
                        String dictSql = this.b(dbField.getDictCode());
                        sb.append(dictSql);
                    }
                }
                if ((dbParamList = this.dbParamDao.list(db.getId())) == null || dbParamList.size() <= 0) continue;
                Map<String, String> jmReportDbParamMap = org.jeecg.modules.jmreport.desreport.util.i.a(JmReportDbParam.class);
                for (JmReportDbParam dbParam : dbParamList) {
                    String dbParamSql = org.jeecg.modules.jmreport.desreport.util.i.a(dbParam, JmReportDbParam.class, "jimu_report_db_param", jmReportDbParamMap);
                    sb.append(dbParamSql);
                    String dictSql = this.b(dbParam.getDictCode());
                    sb.append(dictSql);
                }
            }
        }
        return sb.toString();
    }

    private String b(String dictCode) {
        if (dictCode != null && !"".equals(dictCode)) {
            StringBuffer sb = new StringBuffer();
            sb.append("\r\n");
            JimuReportDict dict = this.dictService.getByCode(dictCode);
            if (dict != null) {
                String dictSql = org.jeecg.modules.jmreport.desreport.util.i.a(dict, JimuReportDict.class, "jimu_dict", null);
                sb.append(dictSql);
                List<JimuReportDictItem> dictItemList = this.jimuDictItemService.selectItemsByMainId(dict.getId());
                String dictItemSql = org.jeecg.modules.jmreport.desreport.util.i.a(dictItemList, JimuReportDictItem.class, "jimu_dict_item");
                sb.append(dictItemSql);
            }
            return sb.toString();
        }
        return "";
    }

    @Override
    public Map<String, Object> getDataById(JimuReport report, JSONObject paramJson, boolean onlyPageData, List<String> excelDbcode) {
        long startTime = System.currentTimeMillis();
        HashMap<String, Object> resultMap = new HashMap<String, Object>(5);
        if (report == null) {
            return resultMap;
        }
        JSONObject replaceParams = new JSONObject();
        replaceParams.putAll((Map)paramJson);
        List<JmReportDb> dbList = this.reportDbDao.selectList(report.getId());
        if (dbList == null) {
            return resultMap;
        }
        String groupField = "";
        JSONObject reportJson = report.getJsonStrJson();
        JSONArray dbexps = null;
        ArrayList<JmExpression> expList = new ArrayList<JmExpression>();
        boolean loopQuerySub = false;
        if (reportJson != null) {
            if (reportJson.containsKey((Object)"groupField") && reportJson.containsKey((Object)"isGroup")) {
                groupField = reportJson.getString("groupField");
            }
            dbexps = reportJson.getJSONArray("dbexps");
            loopQuerySub = org.jeecg.modules.jmreport.desreport.service.a.f.a(reportJson);
        }
        if (dbexps != null && dbexps.size() > 0) {
            for (int i2 = 0; i2 < dbexps.size(); ++i2) {
                String expString = dbexps.getString(i2);
                JmExpression jmExp = new JmExpression(expString);
                expList.add(jmExp);
            }
        }
        String printAll = paramJson.getString("printAll");
        List<JimuReportLink> linkData = this.jimuReportLinkDao.getLinkData("4", report.getId());
        resultMap.put("&dbLink&", linkData);
        Map mainSubRef = linkData.stream().filter(ld -> OkConvertUtils.isNotEmpty(ld.getParameter())).map(ld -> JSONObject.parseObject((String)ld.getParameter().toString())).collect(Collectors.groupingBy(p -> p.getString("main"), Collectors.mapping(o -> o.getString("sub"), Collectors.toSet())));
        dbList = this.a(dbList, linkData);
        HashMap<String, Stack<Map<String, Object>>> mainDataMap = new HashMap<String, Stack<Map<String, Object>>>(5);
        JSONObject paramJsonClone = OkConvertUtils.jsonDeepClone(paramJson);
        Map<String, JSONObject> reportDbParams = this.a(dbList, paramJson);
        List allNumberFiledList = null;
        for (int j = 0; j < dbList.size(); ++j) {
            ReportDbInfo dbInfo;
            JmReportDb reportDb = dbList.get(j);
            if (onlyPageData && !"1".equals(reportDb.getIsPage())) continue;
            String dbCode = reportDb.getDbCode();
            boolean isSub = mainSubRef.values().stream().anyMatch(subCodes -> subCodes.contains(dbCode));
            if (!isSub && null != excelDbcode && excelDbcode.size() > 0 && excelDbcode.contains(reportDb.getDbCode())) continue;
            List<Map<String, Object>> copyDataList = new ArrayList<Map<String, Object>>();
            JSONObject dbParamJson = new JSONObject();
            paramJson = OkConvertUtils.jsonDeepClone(paramJsonClone);
            String subDataKey = this.a(reportDb, mainDataMap, reportDbParams, linkData);
            this.a(paramJson, replaceParams, reportDb);
            this.a(paramJson, dbCode, replaceParams, reportDb);
            List<JmReportDbField> jmReportDbFields = this.dbFieldDao.listByDbId(reportDb.getId());
            if ("2".equals(reportDb.getDbType())) {
                dbInfo = this.a(reportDb, paramJson, copyDataList);
                resultMap.put(dbCode, dbInfo);
            }
            if ("0".equals(reportDb.getDbType())) {
                ReportDbInfo dbInfo2;
                JSONObject paramObject = new JSONObject();
                JSONObject currentParam = reportDbParams.get("shared_query_param");
                JSONObject jsonObject = reportDbParams.get(dbCode);
                paramObject.putAll((Map)currentParam);
                paramObject.putAll((Map)jsonObject);
                HashMap<String, Object> sqlParamsMap = new HashMap<String, Object>();
                String dbSourceKey = reportDb.getDbSource();
                String dbParamType = "jdbc";
                if (OkConvertUtils.isEmpty(dbSourceKey)) {
                    dbParamType = "minidao";
                }
                if (OkConvertUtils.isEmpty(dbSourceKey) && this.jmBaseConfig.getFirewall() != null && this.jmBaseConfig.getFirewall().getDataSourceSafe().booleanValue()) {
                    throw new JimuReportException("\u5b89\u5168\u6a21\u5f0f\u4e0b\uff0c\u4e0d\u5141\u8bb8\u4f7f\u7528\u5e73\u53f0\u6570\u636e\u6e90\uff08\u8bf7\u914d\u7f6e\u6570\u636e\u6e90\uff09\uff01");
                }
                String dbSql = this.getDbSql(reportDb, paramObject, paramJson, expList, groupField, sqlParamsMap, dbParamType);
                a.debug("------\u62a5\u8868\u3010" + dbCode + "\u3011\uff0c\u67e5\u8be2\u7684sql: " + dbSql);
                a.debug("------\u62a5\u8868\u67e5\u8be2\u53c2\u6570: " + ((Object)sqlParamsMap).toString());
                Integer pageSize = OkConvertUtils.getInt(paramJson.get((Object)"pageSize"), 10);
                Integer pageNo = OkConvertUtils.getInt(paramJson.get((Object)"pageNo"), 1);
                String callSql = org.jeecg.modules.jmreport.desreport.util.i.f(dbSql);
                if (OkConvertUtils.isNotEmpty(callSql)) {
                    dbInfo2 = new ReportDbInfo(reportDb.getIsPage(), reportDb.getIsList(), reportDb.getDbType());
                    pageList = this.jmreportDynamicDbUtil.c(dbSourceKey, callSql, (Map<String, Object>)sqlParamsMap);
                    if (OkConvertUtils.isNotEmpty(pageList)) {
                        pageList = ReportUtil.a(pageList);
                    }
                    dbInfo2.setList(pageList);
                    resultMap.put(dbCode, dbInfo2);
                } else if (this.jmReportDbSourceService.isNoSql(dbSourceKey)) {
                    dbInfo2 = null;
                    if (RegexMatches.i(dbSql)) {
                        dbInfo2 = this.a(report.getId(), paramJson, reportDbParams, dbCode, reportDb, expList, groupField, printAll);
                    } else {
                        dbInfo2 = new ReportDbInfo();
                        pageList = this.jmreportNoSqlService.findList(dbSql, dbSourceKey);
                        if (OkConvertUtils.isNotEmpty(pageList)) {
                            pageList = ReportUtil.a(pageList);
                        }
                        dbInfo2.setList(pageList);
                    }
                    resultMap.put(dbCode, dbInfo2);
                } else {
                    dbSql = org.jeecg.modules.jmreport.desreport.util.i.a(dbSql, jmReportDbFields);
                    if (OkConvertUtils.isNotEmpty(dbSourceKey)) {
                        if (OkConvertUtils.isNotEmpty(printAll)) {
                            dbInfo2 = new ReportDbInfo();
                            dataLs = new ArrayList();
                            try {
                                dataLs = this.jmreportDynamicDbUtil.b(dbSourceKey, dbSql, (Map<String, Object>)sqlParamsMap);
                            }
                            catch (Exception e2) {
                                this.a(e2);
                            }
                            if (OkConvertUtils.isNotEmpty(dataLs)) {
                                dataLs = ReportUtil.a(dataLs);
                            }
                            dbInfo2.setList(dataLs);
                            resultMap.put(dbCode, dbInfo2);
                        } else {
                            Long cacheCount;
                            String cacheKey;
                            JSONObject paramJsonCopy = OkConvertUtils.jsonDeepClone(paramJson);
                            if (paramJson.containsKey((Object)"pageNo")) {
                                paramJsonCopy.remove((Object)"pageNo");
                            }
                            try {
                                cacheKey = org.jeecg.modules.jmreport.common.util.g.c(this.jimuTokenClient.getUsername() + report.getId() + dbSourceKey + dbSql + paramJsonCopy.toJSONString());
                                cacheCount = (Long)c.get((Object)cacheKey, () -> -1L);
                            }
                            catch (Exception e3) {
                                throw new RuntimeException(e3);
                            }
                            Map queryCount = new HashMap<String, Long>(5);
                            if (null != cacheCount && -1L != cacheCount) {
                                queryCount.put("total", cacheCount);
                            } else {
                                String countSql = org.jeecg.modules.jmreport.dyndb.util.b.e(dbSql);
                                try {
                                    Object pageTotalObject;
                                    JmreportDynamicDataSourceVo dbSource = JmreportDataSourceCachePool.getCacheDynamicDataSourceModel(dbSourceKey);
                                    if (OkConvertUtils.isEmpty(dbSource.getDbUrl())) {
                                        throw new JimuReportException("\u6570\u636e\u6e90\u914d\u7f6e\u65e0\u6548,\u8bf7\u68c0\u67e5!");
                                    }
                                    if ("sqlserver".equals(dbSource.getDbType().toLowerCase())) {
                                        countSql = MiniDaoUtil.removeOrderBy((String)countSql);
                                    }
                                    if (null != (pageTotalObject = (queryCount = (Map)this.jmreportDynamicDbUtil.a(dbSourceKey, countSql, (Map<String, Object>)sqlParamsMap)).get("total"))) {
                                        c.put((Object)cacheKey, (Object)Long.valueOf(pageTotalObject.toString()));
                                    }
                                }
                                catch (Exception e4) {
                                    this.a(e4);
                                }
                            }
                            int pageTotal = 1;
                            Object pageTotalObject = queryCount.get("total");
                            int pageCount = 0;
                            if (pageTotalObject != null) {
                                pageCount = Integer.parseInt(pageTotalObject.toString());
                                double tempTotal = Double.parseDouble(pageTotalObject.toString()) / (double)pageSize.intValue();
                                pageTotal = (int)Math.ceil(tempTotal);
                            }
                            List<Map<String, Object>> list = null;
                            if ("1".equals(reportDb.getIsPage())) {
                                JmreportDynamicDataSourceVo dbSource = JmreportDataSourceCachePool.getCacheDynamicDataSourceModel(dbSourceKey);
                                String pageSql = MiniDaoUtil.createPageSql((String)dbSource.getDbUrl(), (String)dbSql, (int)pageNo, (int)pageSize);
                                try {
                                    list = this.jmreportDynamicDbUtil.b(dbSourceKey, pageSql, (Map<String, Object>)sqlParamsMap);
                                }
                                catch (Exception e5) {
                                    a.warn(e5.getMessage(), (Throwable)e5);
                                    throw new JimuReportException(e5.getMessage());
                                }
                            }
                            try {
                                list = this.jmreportDynamicDbUtil.b(dbSourceKey, dbSql, (Map<String, Object>)sqlParamsMap);
                            }
                            catch (Exception e6) {
                                a.warn(e6.getMessage(), (Throwable)e6);
                                throw new JimuReportException(e6.getMessage());
                            }
                            ReportDbInfo dbInfo3 = new ReportDbInfo(pageTotal, pageCount, reportDb.getIsPage(), reportDb.getIsList(), reportDb.getDbType());
                            if (OkConvertUtils.isNotEmpty(list)) {
                                list = ReportUtil.a(list);
                            }
                            dbInfo3.setList(list);
                            resultMap.put(dbCode, dbInfo3);
                        }
                    } else if (OkConvertUtils.isNotEmpty(printAll)) {
                        dbInfo2 = new ReportDbInfo();
                        dataLs = new ArrayList();
                        try {
                            dataLs = this.reportDbDao.selectListBySql(dbSql, sqlParamsMap);
                        }
                        catch (Exception e7) {
                            this.a(e7);
                        }
                        if (OkConvertUtils.isNotEmpty(dataLs)) {
                            dataLs = ReportUtil.a(dataLs);
                        }
                        dbInfo2.setList(dataLs);
                        resultMap.put(dbCode, dbInfo2);
                    } else {
                        String isPage = reportDb.getIsPage();
                        String isList = reportDb.getIsList();
                        if ("0".equals(isPage) || OkConvertUtils.isEmpty(isPage)) {
                            pageNo = 1;
                        }
                        ReportDbInfo dbInfo4 = null;
                        if ("1".equals(isPage)) {
                            MiniDaoPage<Map<String, Object>> mapMiniDaoPage = new MiniDaoPage<Map<String, Object>>();
                            try {
                                mapMiniDaoPage = this.reportDbDao.selectPageBySql(dbSql, pageNo, pageSize, sqlParamsMap);
                            }
                            catch (Exception e8) {
                                this.a(e8);
                            }
                            dbInfo4 = new ReportDbInfo(mapMiniDaoPage.getPages(), mapMiniDaoPage.getTotal(), isPage, isList, reportDb.getDbType());
                            List<Map<String, Object>> list = mapMiniDaoPage.getResults();
                            if (OkConvertUtils.isNotEmpty(list)) {
                                list = ReportUtil.a(list);
                            }
                            dbInfo4.setList(list);
                        } else {
                            List<Object> allData = new ArrayList();
                            try {
                                allData = this.reportDbDao.selectListBySql(dbSql, sqlParamsMap);
                            }
                            catch (Exception e9) {
                                this.a(e9);
                            }
                            if (allData != null) {
                                dbInfo4 = new ReportDbInfo(1L, allData.size(), isPage, isList, reportDb.getDbType());
                                if (OkConvertUtils.isNotEmpty(allData)) {
                                    allData = ReportUtil.a(allData);
                                }
                                dbInfo4.setList(allData);
                            }
                        }
                        resultMap.put(dbCode, dbInfo4);
                    }
                }
                dbInfo2 = (ReportDbInfo)resultMap.get(dbCode);
                List<Map<String, Object>> dataList2 = dbInfo2.getList();
                copyDataList = OkConvertUtils.deepCopy(dataList2);
                this.replaceDbCode(reportDb, dataList2);
                dbInfo2.setList(dataList2);
                resultMap.replace(dbCode, dbInfo2);
            } else if ("5".equals(reportDb.getDbType()) || "6".equals(reportDb.getDbType())) {
                dbInfo = this.a(report.getId(), paramJson, reportDbParams, dbCode, reportDb, expList, groupField, printAll);
                List<Map<String, Object>> dataList = dbInfo.getList();
                copyDataList = OkConvertUtils.deepCopy(dataList);
                this.replaceDbCode(reportDb, dataList);
                dbInfo.setList(dataList);
                resultMap.put(dbCode, dbInfo);
            } else if ("1".equals(reportDb.getDbType())) {
                a.debug("\u62a5\u8868API \u63a5\u53e3show(\u9884\u89c8)");
                JSONObject requestParam = this.getApiRequestParams(reportDb, reportDbParams, printAll, groupField);
                String token = this.jimuTokenClient.getToken();
                Map map = new HashMap(5);
                try {
                    map = this.getApiData(reportDb, token, requestParam);
                }
                catch (ResourceAccessException e10) {
                    throw new JimuReportException("api\u8fde\u63a5\u8d85\u65f6\uff0c\u8bf7\u91cd\u8bd5\uff01");
                }
                catch (JimuReportException e11) {
                    throw new JimuReportException(e11.getMessage());
                }
                catch (Exception e12) {
                    a.warn(e12.getMessage(), (Throwable)e12);
                }
                ReportDbInfo dbInfo5 = new ReportDbInfo(reportDb.getIsPage(), reportDb.getIsList(), reportDb.getDbType());
                Object dataList = map.get("dataList");
                if (OkConvertUtils.isNotEmpty(dataList)) {
                    this.b(reportDb, paramJson, (List)dataList);
                    dbInfo5.setList((List)dataList);
                }
                if (OkConvertUtils.isEmpty(printAll)) {
                    Object obj = map.get("linkList");
                    if (OkConvertUtils.isNotEmpty(obj)) {
                        dbInfo5.setLinkList((List)obj);
                    }
                    dbInfo5.setTotal(org.jeecg.modules.jmreport.common.util.e.a(map.get("total"), 0L));
                    dbInfo5.setCount(org.jeecg.modules.jmreport.common.util.e.a(map.get("count"), 0L));
                }
                if (null != dbInfo5.getList()) {
                    List<Map<String, Object>> dataList2 = dbInfo5.getList();
                    copyDataList = OkConvertUtils.deepCopy(dataList2);
                    this.replaceDbCode(reportDb, dataList2);
                    dbInfo5.setList(dataList2);
                }
                resultMap.put(dbCode, dbInfo5);
            }
            if ("3".equals(reportDb.getDbType())) {
                dbInfo = this.a(reportDb, paramJson, printAll, dbCode);
                copyDataList = OkConvertUtils.deepCopy(dbInfo.getList());
                resultMap.put(dbCode, dbInfo);
            }
            ReportDbInfo info = (ReportDbInfo)resultMap.get(dbCode);
            List<Map<String, Object>> currentList = info.getList();
            Map<String, String> dbFiledMap = jmReportDbFields.stream().filter(item -> "richText".equals(item.getWidgetType())).collect(Collectors.toMap(JmReportDbField::getFieldName, JmReportDbField::getFieldName));
            for (int i3 = 0; i3 < currentList.size(); ++i3) {
                Map<String, Object> map = currentList.get(i3);
                for (String key : map.keySet()) {
                    String value;
                    Object o2 = map.get(key);
                    if (o2 == null) continue;
                    String temp = o2.toString();
                    if (!CollectionUtils.isEmpty(dbFiledMap) && dbFiledMap.containsKey(key)) {
                        value = UriUtils.encode((String)temp, (String)"UTF-8");
                        map.put(key, value);
                        continue;
                    }
                    if (temp.indexOf("\"") < 0) continue;
                    value = temp.replaceAll("\"", "\u201c");
                    map.put(key, value);
                }
            }
            if (mainSubRef.containsKey(dbCode)) {
                if (loopQuerySub && null != info.getList() && info.getList().size() > 1 && ("1".equals(info.getIsList()) || "true".equals(printAll))) {
                    int newSubSize = info.getList().size() - 1;
                    Set subDbs = mainSubRef.get(dbCode);
                    for (String subCode : subDbs) {
                        Optional<JmReportDb> subDbOpt = dbList.stream().filter(jmReportDb -> jmReportDb.getDbCode().equals(subCode)).findFirst();
                        if (!subDbOpt.isPresent()) continue;
                        JmReportDb subRepDb = subDbOpt.get();
                        for (int i4 = 0; i4 < newSubSize; ++i4) {
                            dbList.add(subRepDb);
                        }
                    }
                }
                this.a(reportDb, mainDataMap, copyDataList, linkData, loopQuerySub);
            }
            List dbNumberFiled = jmReportDbFields.stream().filter(item -> "number".equals(item.getWidgetType())).map(item -> item.getFieldName()).collect(Collectors.toList());
            if (CollectionUtils.isEmpty(allNumberFiledList)) {
                allNumberFiledList = OkConvertUtils.deepCopy(dbNumberFiled);
            } else {
                allNumberFiledList.addAll(dbNumberFiled);
            }
            info.setList(org.jeecg.modules.jmreport.desreport.util.b.a(info.getList()));
            resultMap.replace(dbCode, info);
            if (!isSub) continue;
            HashMap<CallSite, List<Map<String, Object>>> subData = (HashMap<CallSite, List<Map<String, Object>>>)resultMap.get("subData");
            if (null == subData) {
                subData = new HashMap<CallSite, List<Map<String, Object>>>();
            }
            subData.put((CallSite)((Object)(dbCode + subDataKey)), info.getList());
            resultMap.put("subData", subData);
        }
        String pyStr = report.getPyStr();
        if (null != pyStr && !pyStr.isEmpty()) {
            Map pyEnhance = null;
            try {
                pyEnhance = (Map)JSONObject.parseObject((String)pyStr, Map.class);
            }
            catch (Exception dbCode) {
                // empty catch block
            }
            if (pyEnhance != null && pyEnhance.containsKey("afterGetData")) {
                this.a((String)pyEnhance.get("afterGetData"), dbList, resultMap);
            }
        }
        Map<String, String> expVals = JmExpression.getExpMapByList(expList);
        resultMap.put("expData", expVals);
        resultMap.put("replaceParams", replaceParams);
        resultMap.put("numberFieldList", allNumberFiledList);
        long elapsedTime = System.currentTimeMillis() - startTime;
        return resultMap;
    }

    private static boolean a(JSONObject reportJson) {
        JSONArray loopBlock;
        if (reportJson.containsKey((Object)"loopBlockList") && OkConvertUtils.isNotEmpty(loopBlock = reportJson.getJSONArray("loopBlockList"))) {
            return true;
        }
        JSONObject rows = reportJson.getJSONObject("rows");
        if (OkConvertUtils.isNotEmpty(rows)) {
            for (Map.Entry entry : rows.entrySet()) {
                String rowString;
                String rowKey = (String)entry.getKey();
                Object row = entry.getValue();
                if (!OkConvertUtils.isNotEmpty(row) || !(row instanceof JSONObject) || RenderUtil.a(rowString = ((JSONObject)row).toJSONString()) <= 1 || rowString.contains("$")) continue;
                return true;
            }
        }
        return false;
    }

    private ReportDbInfo a(String reportId, JSONObject paramJson, Map<String, JSONObject> reportDbParams, String dbCode, JmReportDb reportDb, List<JmExpression> expList, String groupField, String printAll) {
        JSONArray customSortFields;
        Object realGroupField;
        String[] groupSplit;
        Stream<JmReportDbField> jmReportDbFieldStream;
        JSONObject shardParams = reportDbParams.get("shared_query_param");
        JSONObject currentDbParams = reportDbParams.get(dbCode);
        JSONObject paramObject = new JSONObject();
        paramObject.putAll((Map)shardParams);
        paramObject.putAll((Map)currentDbParams);
        List<JmReportDbField> jmReportDbFields = this.jmReportDbFieldService.queryFieldsByDbcode(reportDb.getJimuReportId(), reportDb.getDbCode());
        Map<Object, Object> fieldMapping = new HashMap();
        if (OkConvertUtils.isNotEmpty(jmReportDbFields) && (jmReportDbFieldStream = jmReportDbFields.stream().filter(f2 -> !f2.getFieldName().equals(f2.getFieldNamePhysics()))).findAny().isPresent()) {
            fieldMapping = jmReportDbFields.stream().filter(f2 -> f2.getFieldName() != null && f2.getFieldNamePhysics() != null).filter(f2 -> !f2.getFieldName().equals(f2.getFieldNamePhysics())).collect(Collectors.toMap(JmReportDbField::getFieldName, JmReportDbField::getFieldNamePhysics));
        }
        if (OkConvertUtils.isNotEmpty(groupField) && OkConvertUtils.isNotEmpty(groupSplit = groupField.split("\\.")) && groupSplit.length > 1 && fieldMapping.containsKey(realGroupField = groupSplit[1])) {
            groupField = groupField.replace((CharSequence)realGroupField, (CharSequence)fieldMapping.get(realGroupField));
        }
        if (OkConvertUtils.isNotEmpty(customSortFields = paramJson.getJSONArray("customTableTitleSorts"))) {
            for (Object o : customSortFields) {
                String orderFieldName;
                JSONObject customSortField;
                if (o == null || !(customSortField = (JSONObject)o).getString("dbCode").equals(reportDb.getDbCode()) || !OkConvertUtils.isNotEmpty(orderFieldName = customSortField.getString("field")) || !fieldMapping.containsKey(orderFieldName)) continue;
                customSortField.put("field", fieldMapping.get(orderFieldName));
            }
        }
        fieldMapping = fieldMapping.entrySet().stream().collect(Collectors.toMap(Map.Entry::getValue, Map.Entry::getKey));
        HashMap<String, Object> sqlParamsMap = new HashMap<String, Object>();
        String dbSql = this.getDbSql(reportDb, paramObject, paramJson, expList, groupField, sqlParamsMap, "jdbc");
        a.debug("------\u62a5\u8868\u3010" + dbCode + "\u3011\uff0c\u67e5\u8be2\u7684sql: " + dbSql);
        a.debug("------\u62a5\u8868\u67e5\u8be2\u53c2\u6570: " + ((Object)sqlParamsMap).toString());
        try {
            ReportDbInfo dbInfo;
            String dbSourceKey = reportDb.getDbSource();
            if (OkConvertUtils.isNotEmpty(printAll)) {
                List<Map<String, Object>> dataList = this.jmreportNoSqlService.findListByCalcite(dbSourceKey, dbSql, sqlParamsMap, fieldMapping);
                if (OkConvertUtils.isNotEmpty(dataList)) {
                    dataList = ReportUtil.a(dataList);
                }
                dbInfo = new ReportDbInfo();
                dbInfo.setList(dataList);
            } else {
                Object pageTotalObject;
                int pageSize = OkConvertUtils.getInt(paramJson.get((Object)"pageSize"), 10);
                int pageNo = OkConvertUtils.getInt(paramJson.get((Object)"pageNo"), 1);
                JSONObject paramJsonCopy = OkConvertUtils.jsonDeepClone(paramJson);
                if (paramJson.containsKey((Object)"pageNo")) {
                    paramJsonCopy.remove((Object)"pageNo");
                }
                String cacheKey = org.jeecg.modules.jmreport.common.util.g.c(this.jimuTokenClient.getUsername() + reportId + dbSourceKey + dbSql + paramJsonCopy.toJSONString());
                Long cacheCount = (Long)c.get((Object)cacheKey, () -> -1L);
                Map queryCount = new HashMap<String, Long>(1);
                if (null != cacheCount && -1L != cacheCount) {
                    queryCount.put("total", cacheCount);
                } else {
                    String countSql = org.jeecg.modules.jmreport.dyndb.util.b.e(dbSql);
                    queryCount = (Map)this.jmreportNoSqlService.findOneByCalcite(dbSourceKey, countSql, sqlParamsMap);
                    pageTotalObject = queryCount.get("total");
                    if (null != pageTotalObject) {
                        c.put((Object)cacheKey, (Object)Long.valueOf(pageTotalObject.toString()));
                    }
                }
                int pageTotal = 1;
                pageTotalObject = queryCount.get("total");
                int pageCount = 0;
                if (pageTotalObject != null) {
                    pageCount = Integer.parseInt(pageTotalObject.toString());
                    double tempTotal = Double.parseDouble(pageTotalObject.toString()) / (double)pageSize;
                    pageTotal = (int)Math.ceil(tempTotal);
                }
                List<Object> dataList = new ArrayList();
                if ("1".equals(reportDb.getIsPage())) {
                    String pageSql = MiniDaoUtil.createPageSql((String)"jdbc:mysql:", (String)dbSql, (int)pageNo, (int)pageSize);
                    dataList = this.jmreportNoSqlService.findListByCalcite(dbSourceKey, pageSql, sqlParamsMap, fieldMapping);
                } else {
                    dataList = this.jmreportNoSqlService.findListByCalcite(dbSourceKey, dbSql, sqlParamsMap, fieldMapping);
                }
                dbInfo = new ReportDbInfo(pageTotal, pageCount, reportDb.getIsPage(), reportDb.getIsList(), reportDb.getDbType());
                if (OkConvertUtils.isNotEmpty(dataList)) {
                    dataList = ReportUtil.a(dataList);
                }
                dbInfo.setList(dataList);
            }
            return dbInfo;
        }
        catch (Exception e2) {
            this.a(e2);
            return new ReportDbInfo();
        }
    }

    private void a(String pyPath, List<JmReportDb> dbList, Map<String, Object> resultMap) {
        HashMap pyArgs = new HashMap();
        dbList.stream().map(JmReportDb::getDbCode).forEach(dbCode -> {
            if (resultMap.containsKey(dbCode)) {
                pyArgs.put(dbCode, resultMap.get(dbCode));
            }
        });
        String jsonPyParam = JSONObject.toJSONString(pyArgs);
        if (!jsonPyParam.isEmpty()) {
            jsonPyParam = org.jeecg.modules.jmreport.common.util.g.a(jsonPyParam.getBytes(StandardCharsets.UTF_8));
        }
    }

    public void a(JSONObject paramJson, String dbCode, JSONObject replaceParams, JmReportDb reportDb) {
        List<JmReportDbField> list = this.dbFieldDao.listByDbIdNotNull(reportDb.getId());
        for (String next : paramJson.keySet()) {
            Object text;
            String newDbCode;
            if (!next.contains(newDbCode = dbCode + "__") || !OkConvertUtils.isNotEmpty(text = paramJson.get((Object)next))) continue;
            String replace = next.replace(newDbCode, "");
            String dictText = "";
            for (JmReportDbField dbfiled : list) {
                if (!replace.equals(dbfiled.getFieldName())) continue;
                List<JmDictModel> jmDictModels = null;
                String url = org.jeecg.modules.jmreport.desreport.util.i.a(dbfiled.getDictCode(), null, this.jmBaseConfig.getApiBasePath());
                if (url.contains("http")) {
                    dbfiled.setDictCode(url);
                    jmDictModels = this.a(dbfiled);
                } else {
                    jmDictModels = this.getDictListByCode(dbfiled, reportDb.getDbSource());
                }
                ArrayList collect = new ArrayList();
                if (null == jmDictModels) continue;
                dictText = this.a(jmDictModels, text.toString());
            }
            if (OkConvertUtils.isNotEmpty(dictText)) {
                replaceParams.put(replace, (Object)dictText.substring(0, dictText.lastIndexOf(",")));
                continue;
            }
            replaceParams.put(replace, text);
        }
    }

    public void a(JSONObject paramJson, JSONObject replaceParams, JmReportDb reportDb) {
        List<JmReportDbParam> paramList = this.dbParamDao.list(reportDb.getId());
        for (String next : paramJson.keySet()) {
            if (Arrays.asList(JmConst.TRANSLATE_IGNORE_FIELDS).contains(next)) continue;
            Object text = paramJson.get((Object)next);
            String dictText = "";
            if (OkConvertUtils.isNotEmpty(text)) {
                for (JmReportDbParam dbParam : paramList) {
                    List<JmDictModel> jmDictModels = this.dictService.queryDictListByCode(dbParam.getDictCode(), dbParam.getParamName(), null, reportDb.getDbSource(), dbParam.getExtJson(), 1, true);
                    if (!OkConvertUtils.isNotEmpty(dbParam.getDictCode()) || !dbParam.getDictCode().equals(next)) continue;
                    dictText = this.a(jmDictModels, text.toString());
                }
            }
            if (OkConvertUtils.isNotEmpty(dictText)) {
                replaceParams.put(next, (Object)dictText.substring(0, dictText.lastIndexOf(",")));
                continue;
            }
            if (replaceParams.containsKey((Object)next)) continue;
            replaceParams.put(next, text);
        }
    }

    private String a(List<JmDictModel> jmDictModels, String text) {
        StringBuilder sb = new StringBuilder();
        List<Object> collect = new ArrayList();
        if (null != jmDictModels) {
            String[] split;
            String textValue = String.valueOf(text);
            for (String str : split = textValue.split(",")) {
                collect = jmDictModels.stream().filter(modal -> str.equals(modal.getValue())).collect(Collectors.toList());
                if (collect.size() <= 0) continue;
                sb.append(((JmDictModel)collect.get(0)).getText()).append(",");
            }
        }
        return sb.toString();
    }

    public String a(JmReportDb reportDb, Map<String, Stack<Map<String, Object>>> mainDataMap, Map<String, JSONObject> reportDbParams, List<JimuReportLink> reportLinkList) {
        String dbCode = reportDb.getDbCode();
        if (null != reportLinkList && reportLinkList.size() > 0) {
            StringBuilder key = new StringBuilder();
            for (JimuReportLink link : reportLinkList) {
                Object parameter = link.getParameter();
                if (null == parameter || !"4".equals(link.getLinkType())) continue;
                JSONObject jsonObject = JSONObject.parseObject((String)parameter.toString());
                if (null == jsonObject || !jsonObject.containsKey((Object)"subReport")) continue;
                JSONArray subReport = jsonObject.getJSONArray("subReport");
                String sub = jsonObject.getString("sub");
                String main = jsonObject.getString("main");
                if (!dbCode.equals(sub)) continue;
                for (int i2 = 0; i2 < subReport.size(); ++i2) {
                    Map<String, Object> map;
                    JSONObject subJsonObject = subReport.getJSONObject(i2);
                    if (!subJsonObject.containsKey((Object)"subParam")) continue;
                    String subParam = subJsonObject.getString("subParam");
                    String mainField = subJsonObject.getString("mainField");
                    String str = main + "_" + mainField;
                    Stack<Map<String, Object>> mainParamstack = mainDataMap.get(str);
                    if (!OkConvertUtils.isNotEmpty(mainParamstack) || !OkConvertUtils.isNotEmpty(map = mainParamstack.pop())) continue;
                    Object mainParam = map.get(mainField);
                    key.append(mainParam).append("_");
                    JSONObject jsonObject1 = reportDbParams.get(dbCode);
                    jsonObject1.put(subParam, mainParam);
                    reportDbParams.put(dbCode, jsonObject1);
                }
            }
            return key.toString();
        }
        return "";
    }

    private List<JmReportDb> a(List<JmReportDb> dbList, List<JimuReportLink> linkData) {
        ArrayList<JmReportDb> mainDbList = new ArrayList<JmReportDb>();
        ArrayList<JmReportDb> subDbList = new ArrayList<JmReportDb>();
        if (dbList.size() > 0) {
            if (null == linkData && linkData.size() == 0) {
                return dbList;
            }
            for (JmReportDb reportDbs : dbList) {
                JmReportDb jmReportDb;
                if ("4".equals(reportDbs.getDbType()) && null != (jmReportDb = this.reportDbDao.get(reportDbs.getJimuSharedSourceId()))) {
                    String dbCode = reportDbs.getDbCode();
                    String page = reportDbs.getIsPage();
                    BeanUtils.copyProperties((Object)jmReportDb, (Object)reportDbs);
                    reportDbs.setDbCode(dbCode);
                    reportDbs.setIsPage(page);
                }
                boolean mainBol = false;
                for (JimuReportLink link : linkData) {
                    Object parameter = link.getParameter();
                    if (null == parameter || !"4".equals(link.getLinkType())) continue;
                    JSONObject jsonObject = JSONObject.parseObject((String)parameter.toString());
                    String main = jsonObject.getString("main");
                    if (!main.equals(reportDbs.getDbCode())) continue;
                    mainBol = true;
                }
                if (mainBol) {
                    mainDbList.add(reportDbs);
                    continue;
                }
                subDbList.add(reportDbs);
            }
            if (null != mainDbList && mainDbList.size() > 0) {
                for (JmReportDb jmReportDb : subDbList) {
                    mainDbList.add(jmReportDb);
                }
                return mainDbList;
            }
        }
        return dbList;
    }

    private void a(JmReportDb reportDb, Map<String, Stack<Map<String, Object>>> mainDataMap, List<Map<String, Object>> dataList, List<JimuReportLink> linkData, boolean loopQuerySub) {
        String dbCode = reportDb.getDbCode();
        for (JimuReportLink link : linkData) {
            String main;
            Object parameter = link.getParameter();
            if (null == parameter || !"4".equals(link.getLinkType())) continue;
            JSONObject jsonObject = JSONObject.parseObject((String)parameter.toString());
            if (null == jsonObject || !jsonObject.containsKey((Object)"subReport") || !(main = jsonObject.getString("main")).equals(dbCode)) continue;
            JSONArray subReport = jsonObject.getJSONArray("subReport");
            for (int i2 = 0; i2 < subReport.size(); ++i2) {
                JSONObject subJsonObject = subReport.getJSONObject(i2);
                if (!subJsonObject.containsKey((Object)"mainField")) continue;
                String mainField = subJsonObject.getString("mainField");
                if (!OkConvertUtils.isNotEmpty(dataList)) continue;
                String key = dbCode + "_" + mainField;
                Stack<Map<String, Object>> paramObjs = mainDataMap.get(key);
                if (null == paramObjs) {
                    paramObjs = new Stack();
                }
                boolean isList = "1".equals(reportDb.getIsList());
                int subLoopTimes = 1;
                if (loopQuerySub) {
                    subLoopTimes = isList ? dataList.size() : 1;
                }
                for (int i1 = 0; i1 < subLoopTimes; ++i1) {
                    Map<String, Object> dataObject = dataList.get(i1);
                    paramObjs.push(dataObject);
                }
                mainDataMap.put(key, paramObjs);
            }
        }
    }

    public ReportDbInfo a(JmReportDb reportDb, JSONObject paramJson, String printAll, String dbCode) {
        String isPage = reportDb.getIsPage();
        Iterator iter = paramJson.keySet().iterator();
        JSONObject requestParam = new JSONObject();
        while (iter.hasNext()) {
            String key = (String)iter.next();
            String value = paramJson.getString(key);
            if (key.contains(dbCode)) {
                key = key.replace(dbCode + "__", "");
            }
            requestParam.put(key, (Object)value);
        }
        List<JmReportDbField> dbFieldList = this.dbFieldDao.listByDbId(reportDb.getId());
        HashMap<String, JmReportDbField> fieldList = new HashMap<String, JmReportDbField>(5);
        if (dbFieldList != null && dbFieldList.size() > 0) {
            for (JmReportDbField dbField : dbFieldList) {
                if (!JmConst.DB_SEARCH_1.equals(dbField.getSearchFlag())) continue;
                fieldList.put(dbField.getFieldName(), dbField);
            }
        }
        ReportDbInfo dbInfo = new ReportDbInfo(reportDb.getIsPage(), reportDb.getIsList(), reportDb.getDbType());
        String jsonData = reportDb.getJsonData();
        JSONObject jsonObject = JSONObject.parseObject((String)jsonData);
        Object dataList = jsonObject.get((Object)"data");
        this.b(reportDb, paramJson, (List)dataList);
        Map<String, Object> pageList = org.jeecg.modules.jmreport.desreport.service.a.f.a(dataList, requestParam, fieldList);
        dbInfo.setList((List)pageList.get("pageList"));
        return dbInfo;
    }

    public static Map<String, Object> a(Object dataList, JSONObject paramJson, Map<String, JmReportDbField> fieldList) {
        HashMap<String, Object> map = new HashMap<String, Object>(5);
        List mapList = (List)dataList;
        ArrayList<Map> newMapList = new ArrayList<Map>();
        for (Map maps : mapList) {
            boolean flag = true;
            flag = org.jeecg.modules.jmreport.desreport.service.a.f.a(paramJson, fieldList, maps);
            if (!flag) continue;
            newMapList.add(maps);
        }
        map.put("pageList", newMapList);
        return map;
    }

    public static boolean a(JSONObject paramJson, Map<String, JmReportDbField> fieldList, Map<String, Object> maps) {
        for (Map.Entry<String, Object> mapValue : maps.entrySet()) {
            boolean flag3;
            boolean flag;
            Object value = mapValue.getValue();
            String key = mapValue.getKey();
            Object object = paramJson.get((Object)key);
            boolean bl = flag = null != object && paramJson.containsKey((Object)key);
            if (!flag && !paramJson.containsKey((Object)(key + "_begin"))) continue;
            JmReportDbField dbField = fieldList.get(key);
            Object begin = paramJson.get((Object)(key + "_begin"));
            Object end = paramJson.get((Object)(key + "_end"));
            if (null == dbField || null == value) continue;
            Integer searchMode = dbField.getSearchMode();
            String widgetType = dbField.getWidgetType();
            String dictCode = dbField.getDictCode();
            String strValue = String.valueOf(value);
            String valueOf = String.valueOf(object);
            if (null == searchMode) {
                searchMode = 1;
            }
            if (OkConvertUtils.isNotEmpty(dictCode)) {
                boolean flag2 = 1 == searchMode || 2 == searchMode || 3 == searchMode;
                if (!flag2 || strValue.equals(valueOf)) continue;
                return false;
            }
            boolean bl2 = flag3 = 1 == searchMode || 3 == searchMode;
            if (flag3 && !strValue.equals(valueOf)) {
                return false;
            }
            if (2 != searchMode) continue;
            String beginStr = String.valueOf(begin);
            String endStr = String.valueOf(end);
            if (!"number".equals(widgetType) && beginStr.compareTo(strValue) < 0 && strValue.compareTo(endStr) > 0) {
                return false;
            }
            if (!"number".equals(widgetType)) continue;
            Double strNumber = Double.valueOf(strValue);
            Double beginDouble = Double.valueOf(beginStr);
            Double endDouble = Double.valueOf(endStr);
            if (!(beginDouble < strNumber) || !(strNumber > endDouble)) continue;
            return false;
        }
        return true;
    }

    public Map importExcel(MultipartFile file) throws IOException {
        InputStream exlFile = file.getInputStream();
        Workbook wb = WorkbookFactory.create((InputStream)exlFile);
        Sheet sheet = wb.getSheetAt(0);
        IdentityHashMap<String, Cloneable> map = new IdentityHashMap<String, Cloneable>(5);
        ArrayList mapStyle = new ArrayList();
        IdentityHashMap map1 = new IdentityHashMap(5);
        ArrayList<String> mergesList = new ArrayList<String>();
        ArrayList<CallSite> arrList = new ArrayList<CallSite>();
        HashMap colsMap = new HashMap(5);
        int n = 0;
        for (Row row : sheet) {
            int rowNumber = row.getRowNum();
            IdentityHashMap<String, Serializable> map2 = new IdentityHashMap<String, Serializable>(5);
            IdentityHashMap map3 = new IdentityHashMap(5);
            for (Cell cell : row) {
                String format = "";
                IdentityHashMap<String, Object> map4 = new IdentityHashMap<String, Object>(5);
                IdentityHashMap<String, Integer> colMap = new IdentityHashMap<String, Integer>(5);
                if (cell.getCellTypeEnum() != CellType.BLANK) {
                    switch (cell.getCellTypeEnum()) {
                        case STRING: {
                            if (!OkConvertUtils.isNotEmpty(cell.getRichStringCellValue().getString())) break;
                            map4.put("text", cell.getRichStringCellValue().getString());
                            break;
                        }
                        case NUMERIC: {
                            String dataFormatString = cell.getCellStyle().getDataFormatString();
                            if (DateUtil.isCellDateFormatted((Cell)cell) || !"General".equals(dataFormatString)) {
                                Date dateCellValue = cell.getDateCellValue();
                                String dataFormat = "";
                                dataFormat = OkConvertUtils.isNotEmpty(dataFormatString) ? this.a(dataFormatString, dateCellValue, format) : cell.getDateCellValue().toString();
                                map4.put("text", dataFormat);
                                break;
                            }
                            format = "number";
                            BigDecimal bd = new BigDecimal(cell.getNumericCellValue());
                            map4.put("text", bd.toPlainString());
                            break;
                        }
                        case BOOLEAN: {
                            map4.put("text", cell.getRichStringCellValue());
                            break;
                        }
                    }
                    cellNum = cell.getColumnIndex();
                    mergedResult = this.a(sheet, rowNumber, cellNum, mergesList);
                    if (mergedResult.isMerged()) {
                        arr = new int[]{};
                        arr = new int[]{mergedResult.getEndRow() - mergedResult.getStartRow(), mergedResult.getEndCol() - mergedResult.getStartCol()};
                        String s = mergedResult.getEndRow() + "," + mergedResult.getStartRow() + "," + mergedResult.getEndCol() + "," + mergedResult.getStartCol();
                        if (!arrList.contains(s)) {
                            map4.put("merge", arr);
                            arrList.add((CallSite)((Object)s));
                        }
                    }
                    cellStyle = cell.getCellStyle();
                    style = new HashMap(5);
                    if (cellStyle instanceof XSSFCellStyle) {
                        style = this.a((XSSFCellStyle)cellStyle, cell, mergedResult.isMerged());
                    }
                    if (cellStyle instanceof HSSFCellStyle) {
                        style = this.a((HSSFCellStyle)cellStyle, cell, mergedResult.isMerged(), (HSSFWorkbook)wb);
                    }
                    if (OkConvertUtils.isNotEmpty(format)) {
                        style.put("format", format);
                    }
                    mapStyle.add(style);
                    colMap.put("width", (int)sheet.getColumnWidthInPixels(cellNum));
                    colsMap.put(cellNum, colMap);
                    map4.put("style", n);
                    map3.put(cellNum, map4);
                    ++n;
                } else {
                    cellNum = cell.getColumnIndex();
                    mergedResult = this.a(sheet, rowNumber, cellNum, mergesList);
                    if (mergedResult.isMerged()) {
                        arr = new int[]{};
                        arr = new int[]{mergedResult.getEndRow() - mergedResult.getStartRow(), mergedResult.getEndCol() - mergedResult.getStartCol()};
                        if (!arrList.contains(arr[0] + "," + arr[1])) {
                            map4.put("merge", arr);
                            arrList.add((CallSite)((Object)(arr[0] + "," + arr[1])));
                        }
                    }
                    if (!mergedResult.isMerged()) {
                        cellStyle = cell.getCellStyle();
                        style = new HashMap(5);
                        if (cellStyle instanceof XSSFCellStyle) {
                            style = this.a((XSSFCellStyle)cellStyle, cell, mergedResult.isMerged());
                        }
                        if (cellStyle instanceof HSSFCellStyle) {
                            style = this.a((HSSFCellStyle)cellStyle, cell, mergedResult.isMerged(), (HSSFWorkbook)wb);
                        }
                        mapStyle.add(style);
                        map4.put("styles", n);
                        map3.put(cellNum, map4);
                        ++n;
                    }
                }
                map.put("styles", mapStyle);
                map2.put("cells", map3);
                map2.put("height", Double.valueOf((double)row.getHeightInPoints() + 9.5));
            }
            if (OkConvertUtils.isNotEmpty(map2)) {
                map1.put(rowNumber, map2);
            }
            map.put("rows", map1);
            map.put("merges", mergesList);
            map.put("cols", colsMap);
        }
        return map;
    }

    private Map<String, Object> a(HSSFCellStyle cellStyle, Cell cell, boolean isMerged, HSSFWorkbook workbook) {
        String[] arrs;
        String importExcelRgb;
        short color;
        byte underline;
        HashMap<String, Object> cellstyle = new HashMap<String, Object>(5);
        HashMap<String, String[]> border = new HashMap<String, String[]>(5);
        HashMap<String, Object> font = new HashMap<String, Object>(5);
        String fontName = ((HSSFCell)cell).getCellStyle().getFont((Workbook)workbook).getFontName();
        if (OkConvertUtils.isNotEmpty(fontName)) {
            font.put("name", fontName);
        }
        if (((HSSFCell)cell).getCellStyle().getFont((Workbook)workbook).getBold()) {
            font.put("bold", true);
        }
        if (((HSSFCell)cell).getCellStyle().getFont((Workbook)workbook).getItalic()) {
            font.put("italic", true);
        }
        if (((HSSFCell)cell).getCellStyle().getFont((Workbook)workbook).getStrikeout()) {
            cellstyle.put("strike", true);
        }
        if ((underline = ((HSSFCell)cell).getCellStyle().getFont((Workbook)workbook).getUnderline()) > 0) {
            cellstyle.put("underline", true);
        }
        if (((HSSFCell)cell).getCellStyle().getFont((Workbook)workbook).getBold()) {
            font.put("bold", true);
        }
        font.put("size", ((HSSFCell)cell).getCellStyle().getFont((Workbook)workbook).getFontHeightInPoints());
        if (cellStyle.getBorderBottomEnum() == BorderStyle.THIN) {
            color = cellStyle.getBottomBorderColor();
            importExcelRgb = this.a(color, workbook);
            arrs = new String[]{"thin", importExcelRgb};
            border.put("bottom", arrs);
        }
        if (cellStyle.getBorderLeftEnum() == BorderStyle.THIN) {
            color = cellStyle.getLeftBorderColor();
            importExcelRgb = this.a(color, workbook);
            arrs = new String[]{"thin", importExcelRgb};
            border.put("left", arrs);
        }
        if (cellStyle.getBorderRightEnum() == BorderStyle.THIN) {
            color = cellStyle.getRightBorderColor();
            importExcelRgb = this.a(color, workbook);
            arrs = new String[]{"thin", importExcelRgb};
            border.put("right", arrs);
        }
        if (cellStyle.getBorderTopEnum() == BorderStyle.THIN) {
            color = cellStyle.getTopBorderColor();
            importExcelRgb = this.a(color, workbook);
            arrs = new String[]{"thin", importExcelRgb};
            border.put("top", arrs);
        }
        if (cellStyle.getAlignmentEnum() == HorizontalAlignment.CENTER) {
            cellstyle.put("align", "center");
        }
        if (cellStyle.getBorderBottomEnum() == BorderStyle.THIN && cellStyle.getBorderLeftEnum() == BorderStyle.THIN && cellStyle.getBorderTopEnum() == BorderStyle.THIN && isMerged) {
            color = cellStyle.getLeftBorderColor();
            importExcelRgb = this.a(color, workbook);
            arrs = new String[]{"thin", importExcelRgb};
            border.put("right", arrs);
        }
        if (cellStyle.getBorderRightEnum() != BorderStyle.NONE || cellStyle.getBorderBottomEnum() != BorderStyle.NONE || cellStyle.getBorderLeftEnum() != BorderStyle.NONE || cellStyle.getBorderTopEnum() != BorderStyle.NONE) {
            cellstyle.put("border", border);
        }
        HSSFFont font1 = ((HSSFCell)cell).getCellStyle().getFont((Workbook)workbook);
        short fontColor = font1.getColor();
        String fontExcelRgb = this.a(fontColor, workbook);
        cellstyle.put("color", fontExcelRgb);
        short backgroundColor = cellStyle.getFillForegroundColor();
        String backExcelRgb = "";
        backExcelRgb = 64 == backgroundColor ? "#ffffff" : this.a(backgroundColor, workbook);
        cellstyle.put("bgcolor", backExcelRgb);
        cellstyle.put("font", font);
        return cellstyle;
    }

    private String a(String dataFormatString, Date dateCellValue, String format) {
        String dataFormat = "";
        if ("yyyy\"\u5e74\"m\"\u6708\"d\"\u65e5\";@".equals(dataFormatString)) {
            dataFormat = org.jeecg.modules.jmreport.common.util.h.a(dateCellValue, "yyyy\u5e74MM\u6708dd\u65e5");
            format = "date2";
        } else if ("yyyy/m/d;@".equals(dataFormatString)) {
            dataFormat = org.jeecg.modules.jmreport.common.util.h.a(dateCellValue, "yyyy/MM/dd");
            format = "date";
        } else if ("h:mm:ss;@".equals(dataFormatString)) {
            dataFormat = org.jeecg.modules.jmreport.common.util.h.a(dateCellValue, "HH:mm:ss");
            format = "time";
        } else if ("yyyy/m/d\\ h:mm:ss".equals(dataFormatString)) {
            dataFormat = org.jeecg.modules.jmreport.common.util.h.a(dateCellValue, "yyyy/MM/dd HH:mm:ss");
            format = "datetime";
        } else {
            int m2;
            if (dataFormatString.contains("y")) {
                format = (String)format + "yyyy";
            }
            if (dataFormatString.contains("m") && (1 == (m2 = org.jeecg.modules.jmreport.common.util.h.a(dataFormatString, "m")) || 3 == m2)) {
                format = OkConvertUtils.isNotEmpty(format) ? (String)format + "-MM" : (String)format + "MM";
            }
            if (dataFormatString.contains("d")) {
                format = (String)format + "-dd";
            }
            if (dataFormatString.contains("h")) {
                format = (String)format + " HH";
            }
            if (dataFormatString.contains("mm")) {
                format = OkConvertUtils.isNotEmpty(format) ? (String)format + ":mm" : (String)format + "mm";
            }
            if (dataFormatString.contains("s")) {
                format = (String)format + ":ss";
            }
            dataFormat = org.jeecg.modules.jmreport.common.util.h.a(dateCellValue, (String)format);
        }
        return dataFormat;
    }

    private Map<String, Object> a(XSSFCellStyle cellStyle, Cell cell, boolean isMerged) {
        byte[] brgb;
        XSSFColor backgroundColor;
        XSSFColor xssfColor;
        byte[] fontCol;
        String[] arrs;
        String importExcelRgb;
        XSSFColor color;
        byte underline;
        HashMap<String, Object> cellstyle = new HashMap<String, Object>(5);
        HashMap<String, String[]> border = new HashMap<String, String[]>(5);
        HashMap<String, Object> font = new HashMap<String, Object>(5);
        String fontName = ((XSSFCell)cell).getCellStyle().getFont().getFontName();
        if (OkConvertUtils.isNotEmpty(fontName)) {
            font.put("name", fontName);
        }
        if (((XSSFCell)cell).getCellStyle().getFont().getBold()) {
            font.put("bold", true);
        }
        if (((XSSFCell)cell).getCellStyle().getFont().getItalic()) {
            font.put("italic", true);
        }
        if (((XSSFCell)cell).getCellStyle().getFont().getStrikeout()) {
            cellstyle.put("strike", true);
        }
        if ((underline = ((XSSFCell)cell).getCellStyle().getFont().getUnderline()) > 0) {
            cellstyle.put("underline", true);
        }
        font.put("size", ((XSSFCell)cell).getCellStyle().getFont().getFontHeightInPoints());
        if (cellStyle.getBorderBottomEnum() == BorderStyle.THIN) {
            color = cellStyle.getBottomBorderXSSFColor();
            importExcelRgb = this.a(color);
            arrs = new String[]{"thin", importExcelRgb};
            border.put("bottom", arrs);
        }
        if (cellStyle.getBorderLeftEnum() == BorderStyle.THIN) {
            color = cellStyle.getLeftBorderXSSFColor();
            importExcelRgb = this.a(color);
            arrs = new String[]{"thin", importExcelRgb};
            border.put("left", arrs);
        }
        if (cellStyle.getBorderRightEnum() == BorderStyle.THIN) {
            color = cellStyle.getLeftBorderXSSFColor();
            importExcelRgb = this.a(color);
            arrs = new String[]{"thin", importExcelRgb};
            border.put("right", arrs);
        }
        if (cellStyle.getBorderTopEnum() == BorderStyle.THIN) {
            color = cellStyle.getLeftBorderXSSFColor();
            importExcelRgb = this.a(color);
            arrs = new String[]{"thin", importExcelRgb};
            border.put("top", arrs);
        }
        if (cellStyle.getAlignmentEnum() == HorizontalAlignment.CENTER) {
            cellstyle.put("align", "center");
        }
        if (cellStyle.getBorderBottomEnum() == BorderStyle.THIN && cellStyle.getBorderLeftEnum() == BorderStyle.THIN && cellStyle.getBorderTopEnum() == BorderStyle.THIN && isMerged) {
            color = cellStyle.getLeftBorderXSSFColor();
            importExcelRgb = this.a(color);
            arrs = new String[]{"thin", importExcelRgb};
            border.put("right", arrs);
        }
        if (cellStyle.getBorderRightEnum() != BorderStyle.NONE || cellStyle.getBorderBottomEnum() != BorderStyle.NONE || cellStyle.getBorderLeftEnum() != BorderStyle.NONE || cellStyle.getBorderTopEnum() != BorderStyle.NONE) {
            cellstyle.put("border", border);
        }
        XSSFFont font1 = ((XSSFCell)cell).getCellStyle().getFont();
        if (font1.getXSSFColor() != null && (fontCol = (xssfColor = font1.getXSSFColor()).getRGB()).length > 2) {
            String fontColor = String.format("#%02X%02X%02X", fontCol[0], fontCol[1], fontCol[2]);
            cellstyle.put("color", fontColor);
        }
        if (null != (backgroundColor = cellStyle.getFillForegroundXSSFColor()) && null != (brgb = backgroundColor.getRGB())) {
            String strrgb = "#" + String.format("%02X", brgb[0]) + String.format("%02X", brgb[1]) + String.format("%02X", brgb[2]);
            String backgroundRgb = this.a(backgroundColor);
            cellstyle.put("bgcolor", backgroundRgb);
        }
        cellstyle.put("font", font);
        return cellstyle;
    }

    public String a(short color, HSSFWorkbook workbook) {
        HSSFColor hc = workbook.getCustomPalette().getColor(color);
        if (hc != null) {
            short[] colors = hc.getTriplet();
            if (3 == colors.length) {
                String strrgb = "#" + String.format("%02X", colors[0]) + String.format("%02X", colors[1]) + String.format("%02X", colors[2]);
                return strrgb;
            }
            return "#000000";
        }
        return "#000000";
    }

    public String a(XSSFColor xssfcolor) {
        if (xssfcolor != null) {
            byte[] brgb = xssfcolor.getRGB();
            if (null != brgb) {
                String strrgb = "#" + String.format("%02X", brgb[0]) + String.format("%02X", brgb[1]) + String.format("%02X", brgb[2]);
                return strrgb;
            }
            return "#000000";
        }
        return "#000000";
    }

    @Override
    public boolean excelQueryName(JimuReport design) {
        boolean bol = false;
        Integer count = 0;
        String tenantId = null;
        if ("tenant".equals(this.jmBaseConfig.getSaasMode())) {
            tenantId = OkConvertUtils.getString(this.jimuTokenClient.getTenantId(), "\u83b7\u53d6\u4e0d\u5230\u79df\u6237ID");
        }
        if (OkConvertUtils.isNotEmpty(design.getId())) {
            JimuReport jimuReport = this.reportDao.get(design.getId());
            if (null != jimuReport && jimuReport.getName() != null) {
                if (!jimuReport.getName().equals(design.getName())) {
                    count = this.reportDao.getCountByName(design.getName(), tenantId);
                    if (count == 0) {
                        bol = true;
                    }
                } else {
                    bol = true;
                }
            } else {
                count = this.reportDao.getCountByName(design.getName(), tenantId);
                if (count == 0) {
                    bol = true;
                }
            }
        } else {
            count = this.reportDao.getCountByName(design.getName(), tenantId);
            if (count == 0) {
                bol = true;
            }
        }
        return bol;
    }

    @Override
    @Transactional(rollbackFor={Exception.class})
    public void reportCopy(JimuReport report) {
        JimuReport jimuReport = this.reportDao.get(report.getId());
        if (jimuReport != null) {
            jimuReport.setId(String.valueOf(SnowflakeIdWorker.generateId()));
            String random = String.format("%04d", new Random().nextInt(9999));
            Object jimuReportCode = "";
            Object jimuReportName = "";
            if (jimuReport.getName().indexOf("\u526f\u672c") == -1 && jimuReport.getCode().indexOf("__") == -1) {
                jimuReportCode = jimuReport.getCode() + "__" + random;
                jimuReportName = jimuReport.getName() + "\u526f\u672c" + random;
            } else {
                String reportCode = jimuReport.getCode();
                if (reportCode.length() > 14) {
                    reportCode = reportCode.substring(0, 14);
                }
                jimuReportCode = reportCode + "__" + random;
                int suffix_index = jimuReport.getName().length();
                if (jimuReport.getName().indexOf("\u526f\u672c") > 0) {
                    suffix_index = jimuReport.getName().indexOf("\u526f\u672c");
                }
                jimuReportName = jimuReport.getName().substring(0, suffix_index) + "\u526f\u672c" + random;
            }
            if (OkConvertUtils.isNotEmpty(jimuReport.getTemplate()) && JmConst.TEMPLATE_FLAG_1.equals(jimuReport.getTemplate())) {
                jimuReport.setType(String.valueOf(JmConst.TEMPLATE_FLAG_0));
            }
            jimuReport.setName((String)jimuReportName);
            jimuReport.setCode((String)jimuReportCode);
            jimuReport.setTemplate(0);
            jimuReport.setCreateBy(report.getCreateBy());
            jimuReport.setCreateTime(report.getCreateTime());
            jimuReport.setViewCount(0L);
            jimuReport.setUpdateTime(null);
            jimuReport.setUpdateBy(null);
            this.reportDao.insert(jimuReport);
        }
        JSONObject jsonObject = jimuReport.getJsonStrJson();
        Object chartList = jsonObject.get((Object)"chartList");
        List<JmReportDb> jmReportDbList = this.reportDbDao.selectList(report.getId());
        if (jmReportDbList.size() > 0) {
            for (JmReportDb jmReportDb : jmReportDbList) {
                List<JmReportDbField> listJrdbf = this.dbFieldDao.listByDbId(jmReportDb.getId());
                List<JmReportDbParam> listJrdbp = this.dbParamDao.list(jmReportDb.getId());
                String oldId = jmReportDb.getId();
                jmReportDb.setId(String.valueOf(SnowflakeIdWorker.generateId()));
                jmReportDb.setJimuReportId(jimuReport.getId());
                if (OkConvertUtils.isNotEmpty(chartList)) {
                    JSONArray chartArray = this.a((JSONArray)chartList, oldId, jmReportDb.getId());
                    chartList = chartArray;
                }
                this.reportDbDao.insert(jmReportDb);
                if (listJrdbf.size() > 0) {
                    for (JmReportDbField jmReportDbField : listJrdbf) {
                        jmReportDbField.setId(String.valueOf(SnowflakeIdWorker.generateId()));
                        jmReportDbField.setJimuReportDbId(jmReportDb.getId());
                        this.dbFieldDao.insert(jmReportDbField);
                    }
                }
                if (listJrdbp.size() <= 0) continue;
                for (JmReportDbParam jmReportDbParam : listJrdbp) {
                    jmReportDbParam.setId(String.valueOf(SnowflakeIdWorker.generateId()));
                    jmReportDbParam.setJimuReportHeadId(jmReportDb.getId());
                    this.dbParamDao.insert(jmReportDbParam);
                }
            }
        }
        this.b(report.getId(), jimuReport.getId());
        if (OkConvertUtils.isNotEmpty(chartList)) {
            jsonObject.put("chartList", chartList);
            jimuReport.setJsonStrJson(jsonObject);
            this.reportDao.update(jimuReport);
        }
    }

    private JSONArray a(JSONArray chartArray, String oldId, String newId) {
        int i2 = 0;
        for (Object chart : chartArray) {
            JSONObject jsonObject;
            Object dataId;
            Object extData;
            JSONObject charts = (JSONObject)chart;
            Object object = extData = OkConvertUtils.isNotEmpty(charts.get((Object)"expData")) ? charts.get((Object)"expData") : charts.get((Object)"extData");
            if (OkConvertUtils.isNotEmpty(extData) && OkConvertUtils.isNotEmpty(dataId = (jsonObject = (JSONObject)extData).get((Object)"dataId")) && oldId.equals(dataId)) {
                jsonObject.put("dataId", (Object)newId);
                charts.put("extData", (Object)jsonObject);
                chartArray.set(i2, (Object)charts);
            }
            ++i2;
        }
        return chartArray;
    }

    private void b(String oldReportId, String newReportId) {
        List<JimuReportLink> linkList = this.jimuReportLinkDao.getLinkData("4", oldReportId);
        if (!OkConvertUtils.isEmptyIterable(linkList)) {
            for (JimuReportLink link : linkList) {
                if (!"4".equals(link.getLinkType())) continue;
                link.setId(String.valueOf(SnowflakeIdWorker.generateId()));
                link.setReportId(newReportId);
                this.jimuReportLinkDao.insert(link);
            }
        }
    }

    private MergedResult a(Sheet sheet, int row, int column, List<String> mergesList) {
        int sheetMergeCount = sheet.getNumMergedRegions();
        for (int i2 = 0; i2 < sheetMergeCount; ++i2) {
            CellRangeAddress range = sheet.getMergedRegion(i2);
            int firstColumn = range.getFirstColumn();
            int lastColumn = range.getLastColumn();
            int firstRow = range.getFirstRow();
            int lastRow = range.getLastRow();
            if (row < firstRow || row > lastRow || column < firstColumn || column > lastColumn) continue;
            String s = range.formatAsString();
            if (!mergesList.contains(s)) {
                mergesList.add(s);
            }
            return new MergedResult(true, firstRow, lastRow, firstColumn, lastColumn);
        }
        return new MergedResult(false, 0, 0, 0, 0);
    }

    @Override
    public Map getApiData(JmReportDb db, String token, JSONObject requestParam) {
        Object apiUrl = db.getApiUrl();
        Map<String, Object> systemParam = new HashMap<String, Object>(5);
        if (OkConvertUtils.isNotEmpty(token)) {
            systemParam = this.jimuTokenClient.getUserInfo(token);
        }
        apiUrl = org.jeecg.modules.jmreport.desreport.util.i.a((String)apiUrl, systemParam, this.jmBaseConfig.getApiBasePath());
        apiUrl = org.jeecg.modules.jmreport.desreport.util.i.j((String)apiUrl);
        a.debug("  \u539f\u59cb apiUrl=" + (String)apiUrl + " , token=" + token);
        apiUrl = ((String)apiUrl).replaceAll("\\$\\{.*\\}", "");
        a.debug("  \u66ff\u6362${} apiUrl=" + (String)apiUrl);
        String apiResult = "";
        if ("0".equals(db.getApiMethod())) {
            for (String key : requestParam.keySet()) {
                String value = requestParam.getString(key);
                if (((String)apiUrl).indexOf(key + "=") < 0) {
                    if (((String)apiUrl).indexOf("?") > 0) {
                        apiUrl = (String)apiUrl + "&" + key + "=" + value;
                        continue;
                    }
                    apiUrl = (String)apiUrl + "?" + key + "=" + value;
                    continue;
                }
                if (!OkConvertUtils.isNotEmpty(value)) continue;
                int i2 = ((String)apiUrl).indexOf(key + "=");
                int i1 = ((String)apiUrl).indexOf("&", i2);
                if (i1 > 0) {
                    apiUrl = ((String)apiUrl).replace(((String)apiUrl).substring(i2, i1), key + "=" + value);
                    continue;
                }
                apiUrl = ((String)apiUrl).replace(((String)apiUrl).substring(i2), key + "=" + value);
            }
            apiUrl = org.jeecg.modules.jmreport.desreport.util.i.i((String)apiUrl);
            apiResult = org.jeecg.modules.jmreport.desreport.util.i.b((String)apiUrl, token);
        } else {
            apiResult = org.jeecg.modules.jmreport.desreport.util.i.a((String)apiUrl, token, requestParam);
        }
        HashMap<String, Object> map = new HashMap<String, Object>(5);
        try {
            JSONObject jso = new JSONObject();
            if (OkConvertUtils.isNotEmpty(apiResult)) {
                jso = JSONObject.parseObject((String)apiResult.toString());
            }
            String dataJson = "";
            String linksJson = "";
            String total = "";
            String count = "";
            String apiConvert = db.getApiConvert();
            if (OkConvertUtils.isEmpty(apiConvert)) {
                if (jso.containsKey((Object)"data") && OkConvertUtils.isNotEmpty(jso.get((Object)"data"))) {
                    dataJson = jso.get((Object)"data").toString();
                }
                if (jso.containsKey((Object)"links") && OkConvertUtils.isNotEmpty(jso.get((Object)"data"))) {
                    linksJson = jso.get((Object)"links").toString();
                }
                if (jso.containsKey((Object)"total")) {
                    total = jso.get((Object)"total") != null ? jso.get((Object)"total").toString() : "0";
                }
                if (jso.containsKey((Object)"count")) {
                    count = jso.get((Object)"count") != null ? jso.get((Object)"count").toString() : "0";
                }
            } else {
                Object bean = JimuSpringContextUtils.getBean(apiConvert);
                if (bean != null && bean instanceof ApiDataConvertAdapter) {
                    ApiDataConvertAdapter adapter = (ApiDataConvertAdapter)bean;
                    dataJson = adapter.getData(jso);
                    linksJson = adapter.getLinks(jso);
                    total = adapter.getTotal(jso);
                    count = adapter.getCount(jso);
                } else {
                    throw new JimuReportException("api\u8f6c\u6362\u5668\u4e0d\u8bc6\u522b\uff0c\u8bf7\u786e\u8ba4!");
                }
            }
            List<Map> listObjectSec = new ArrayList();
            if (OkConvertUtils.isNotEmpty(dataJson)) {
                Object parsedData = JSON.parse((String)dataJson);
                if (parsedData instanceof JSONObject) {
                    Map result = (Map)((JSONObject)parsedData).toJavaObject((TypeReference)new TypeReference<Map<String, Object>>(){});
                    listObjectSec.add(result);
                } else {
                    listObjectSec = (List)parsedData;
                }
            }
            List linkList = (List)JSONArray.parseObject((String)linksJson, List.class);
            map.put("dataList", listObjectSec);
            map.put("linkList", linkList);
            map.put("total", total);
            map.put("count", count);
            if (null != listObjectSec) {
                a.debug("\u62a5\u8868API\u8bf7\u6c42\u7ed3\u679c\u8fd4\u56de\u6570\u91cf\uff1a" + listObjectSec.size());
            }
        }
        catch (Exception e2) {
            e2.printStackTrace();
        }
        return map;
    }

    @Override
    public String getExportReportConfigJsonString(String id) throws Exception {
        HashMap<String, Object> dataMap = new HashMap<String, Object>(5);
        JimuReport report = this.reportDao.get(id);
        String reportStr = org.jeecg.modules.jmreport.common.util.e.c((Object)report);
        dataMap.put("jimu_report", reportStr);
        List<JmReportDb> dbList = this.reportDbDao.selectList(id);
        String dbListEncoded = org.jeecg.modules.jmreport.common.util.e.c(dbList);
        dataMap.put("jimu_report_db_list", dbListEncoded);
        if (dbList != null && dbList.size() > 0) {
            for (JmReportDb db : dbList) {
                List<JmReportDbParam> dbParamList;
                List<JmReportDbField> dbFieldList = this.dbFieldDao.listByDbId(db.getId());
                if (dbFieldList != null && dbFieldList.size() > 0) {
                    String key = "jimu_report_db_field_list" + db.getId();
                    String dbFieldListEncoded = org.jeecg.modules.jmreport.common.util.e.c(dbFieldList);
                    dataMap.put(key, dbFieldListEncoded);
                    for (JmReportDbField dbField : dbFieldList) {
                        String dictCode = dbField.getDictCode();
                        this.a(dataMap, dictCode);
                    }
                }
                if ((dbParamList = this.dbParamDao.list(db.getId())) == null || dbParamList.size() <= 0) continue;
                String key = "jimu_report_db_param" + db.getId();
                String dbParamListEncoded = org.jeecg.modules.jmreport.common.util.e.c(dbParamList);
                dataMap.put(key, dbParamListEncoded);
                for (JmReportDbParam dbParam : dbParamList) {
                    String dictCode = dbParam.getDictCode();
                    this.a(dataMap, dictCode);
                }
            }
        }
        List<JimuReportLink> linkDatas = this.jimuReportLinkDao.getLinkDataByReportId(id);
        JSONObject rows = report.getJsonStrJson().getJSONObject("rows");
        if (OkConvertUtils.isNotEmpty(rows)) {
            List<JimuReportLink> reportLinks;
            ArrayList linkIds = new ArrayList();
            rows.values().stream().filter(Objects::nonNull).filter(row -> row instanceof JSONObject).map(row -> (JSONObject)row).forEach(row -> {
                if (row.containsKey((Object)"cells")) {
                    JSONObject cells = row.getJSONObject("cells");
                    cells.values().stream().filter(Objects::nonNull).filter(cell -> cell instanceof JSONObject).map(cell -> (JSONObject)cell).filter(cell -> cell.containsKey((Object)"linkIds")).forEach(cell -> {
                        String[] ids = cell.getString("linkIds").split(",");
                        if (OkConvertUtils.isNotEmpty(ids)) {
                            linkIds.addAll(Arrays.asList(ids));
                        }
                    });
                }
            });
            if (OkConvertUtils.isNotEmpty(linkIds) && OkConvertUtils.isNotEmpty(reportLinks = this.jimuReportLinkDao.queryByIds(linkIds))) {
                linkDatas.addAll(reportLinks);
            }
        }
        if (OkConvertUtils.isNotEmpty(linkDatas)) {
            linkDatas = new ArrayList<JimuReportLink>(linkDatas.stream().collect(Collectors.toMap(JimuReportLink::getId, o -> o, (existing, replacement) -> existing)).values());
            String linkListEncoded = org.jeecg.modules.jmreport.common.util.e.c(linkDatas);
            dataMap.put("jimu_report_link", linkListEncoded);
        }
        return org.jeecg.modules.jmreport.desreport.util.i.a(dataMap);
    }

    private void a(Map<String, Object> dataMap, String dictCode) {
        JimuReportDict dict;
        if (StringUtils.isNotBlank((CharSequence)dictCode) && OkConvertUtils.isNotEmpty(dict = this.dictService.getByCode(dictCode))) {
            String dictEncoded = org.jeecg.modules.jmreport.common.util.e.c((Object)dict);
            dataMap.put("jimu_dict" + dictCode, dictEncoded);
            List<JimuReportDictItem> dictItemList = this.jimuDictItemService.selectItemsByMainId(dict.getId());
            String dictItemListEncoded = org.jeecg.modules.jmreport.common.util.e.c(dictItemList);
            dataMap.put("jimu_dict_item" + dict.getId(), dictItemListEncoded);
        }
    }

    @Override
    @Transactional(rollbackFor={Exception.class})
    public void importReportJson(MultipartFile file, String type) throws Exception {
        String originalFilename = file.getOriginalFilename();
        if (null != originalFilename) {
            String suffix = FilenameUtils.getExtension((String)originalFilename);
            if (!"json".equals(suffix)) {
                throw new JimuReportException("\u8bf7\u4e0a\u4f20json\u6587\u4ef6");
            }
        } else {
            throw new JimuReportException("\u8bf7\u4e0a\u4f20json\u6587\u4ef6");
        }
        InputStream inputStream = file.getInputStream();
        String content = org.jeecg.modules.jmreport.desreport.util.j.a(inputStream);
        if (StringUtils.isNotBlank((CharSequence)content)) {
            String userName = this.jimuTokenClient.getUsername();
            String tenantId = this.jimuTokenClient.getTenantId();
            HashMap<String, String> valueMapping = new HashMap<String, String>(5);
            JSONObject dataJson = JSONObject.parseObject((String)content);
            if (dataJson.containsKey((Object)"jimu_report")) {
                String reportDecode = dataJson.getString("jimu_report");
                String reportStr = URLDecoder.decode(reportDecode, "UTF-8");
                JimuReport report = (JimuReport)JSONObject.parseObject((String)reportStr).toJavaObject(JimuReport.class);
                String originalReportId = report.getId();
                report.setId(String.valueOf(SnowflakeIdWorker.generateId()));
                report.setCode(org.jeecg.modules.jmreport.common.util.e.a(new Date(), "yyyyMMddHHmmss"));
                report.setViewCount(0L);
                report.setTenantId(tenantId);
                report.setDelFlag(org.jeecg.modules.jmreport.common.constant.a.b);
                report.setTemplate(JmConst.TEMPLATE_FLAG_0);
                report.setCreateBy(userName);
                report.setCreateTime(new Date());
                if (OkConvertUtils.isNotEmpty(type)) {
                    report.setType(type);
                } else {
                    report.setType("0");
                }
                this.reportDao.insert(report);
                valueMapping.put(originalReportId, report.getId());
                this.b(valueMapping, dataJson, report);
                this.a(valueMapping, dataJson, report);
                String jsonStr = report.getJsonStrJson().toJSONString();
                String newJsonStr = org.jeecg.modules.jmreport.common.util.e.b(jsonStr, valueMapping);
                report.setJsonStrJson(JSONObject.parseObject((String)newJsonStr));
                this.reportDao.update(report);
            }
        }
    }

    private void a(Map<String, String> valueMapping, JSONObject dataJson, JimuReport report) throws UnsupportedEncodingException {
        String linkDataStr;
        if (dataJson.containsKey((Object)"jimu_report_link") && OkConvertUtils.isNotEmpty(linkDataStr = dataJson.getString("jimu_report_link"))) {
            String unCodeLinkDataStr = URLDecoder.decode(linkDataStr, "UTF-8");
            List linkDataList = JSONObject.parseArray((String)unCodeLinkDataStr, JimuReportLink.class);
            linkDataList.forEach(jimuReportLink -> {
                if (jimuReportLink.getLinkType().equalsIgnoreCase("0")) {
                    this.a(valueMapping, report, (JimuReportLink)jimuReportLink);
                } else {
                    String originId = jimuReportLink.getId();
                    String newId = String.valueOf(SnowflakeIdWorker.generateId());
                    jimuReportLink.setId(newId);
                    jimuReportLink.setReportId(report.getId());
                    String parameter = (String)jimuReportLink.getParameter();
                    if (OkConvertUtils.isNotEmpty(parameter)) {
                        try {
                            JSONObject parameterJson = JSONObject.parseObject((String)parameter);
                            String mainCode = org.jeecg.modules.jmreport.common.util.e.a(parameterJson.getString("main"), valueMapping);
                            parameterJson.put("main", (Object)mainCode);
                            String subCode = org.jeecg.modules.jmreport.common.util.e.a(parameterJson.getString("sub"), valueMapping);
                            parameterJson.put("sub", (Object)subCode);
                            jimuReportLink.setParameter(parameterJson.toJSONString());
                        }
                        catch (Exception exception) {
                            // empty catch block
                        }
                    }
                    this.jimuReportLinkDao.insert((JimuReportLink)jimuReportLink);
                    valueMapping.put(originId, newId);
                }
            });
        }
    }

    private void a(Map<String, String> valueMapping, JimuReport report, JimuReportLink jimuReportLink) {
        String[] originReportId = new String[]{""};
        valueMapping.forEach((key, val) -> {
            if (val.equals(report.getId())) {
                originReportId[0] = key;
            }
        });
        if (jimuReportLink.getReportId().equalsIgnoreCase(originReportId[0])) {
            String tempLinkReportId = b + originReportId[0];
            List<JimuReportLink> existsLinkDatas = this.jimuReportLinkDao.getLinkDataByReportId(tempLinkReportId);
            if (OkConvertUtils.isNotEmpty(existsLinkDatas)) {
                existsLinkDatas.forEach(existsLinkData -> {
                    existsLinkData.setReportId(report.getId());
                    this.jimuReportLinkDao.update((JimuReportLink)existsLinkData);
                });
            } else {
                String tempId = b + jimuReportLink.getId();
                JimuReportLink existsLinkData2 = this.jimuReportLinkDao.get(tempId);
                if (OkConvertUtils.isEmpty(existsLinkData2)) {
                    jimuReportLink.setId(tempId);
                    jimuReportLink.setReportId(report.getId());
                    this.jimuReportLinkDao.insert(jimuReportLink);
                }
            }
        } else {
            String tempId = b + jimuReportLink.getId();
            JimuReportLink existsLinkData3 = this.jimuReportLinkDao.get(tempId);
            if (OkConvertUtils.isNotEmpty(existsLinkData3)) {
                String originId = jimuReportLink.getId();
                String newId = String.valueOf(SnowflakeIdWorker.generateId());
                existsLinkData3.setId(newId);
                String parameter = (String)existsLinkData3.getParameter();
                if (OkConvertUtils.isNotEmpty(parameter)) {
                    parameter = org.jeecg.modules.jmreport.common.util.e.a(parameter, valueMapping);
                    existsLinkData3.setParameter(parameter);
                }
                valueMapping.put(originId, newId);
                this.jimuReportLinkDao.update(existsLinkData3);
            } else {
                String originId = jimuReportLink.getId();
                String newId = String.valueOf(SnowflakeIdWorker.generateId());
                jimuReportLink.setId(newId);
                String tempLinkReportId = b + jimuReportLink.getReportId();
                jimuReportLink.setReportId(tempLinkReportId);
                String parameter = (String)jimuReportLink.getParameter();
                if (OkConvertUtils.isNotEmpty(parameter)) {
                    parameter = org.jeecg.modules.jmreport.common.util.e.a(parameter, valueMapping);
                    jimuReportLink.setParameter(parameter);
                }
                valueMapping.put(originId, newId);
                this.jimuReportLinkDao.insert(jimuReportLink);
            }
        }
    }

    private void b(Map<String, String> valueMapping, JSONObject dataJson, JimuReport report) throws Exception {
        if (dataJson.containsKey((Object)"jimu_report_db_list")) {
            String userName = this.jimuTokenClient.getUsername();
            String tenantId = this.jimuTokenClient.getTenantId();
            String dbListDecode = dataJson.getString("jimu_report_db_list");
            String dbListJsonString = URLDecoder.decode(dbListDecode, "UTF-8");
            List dbList = JSONObject.parseArray((String)dbListJsonString, JmReportDb.class);
            if (!CollectionUtils.isEmpty((Collection)dbList)) {
                for (JmReportDb db : dbList) {
                    String dbParamKey;
                    String originalId = db.getId();
                    String originalDbCode = db.getDbCode();
                    String dbId = String.valueOf(SnowflakeIdWorker.generateId());
                    db.setId(dbId);
                    db.setDbCode(org.jeecg.modules.jmreport.desreport.util.i.a(10));
                    db.setJimuReportId(report.getId());
                    db.setCreateBy(userName);
                    db.setCreateTime(new Date());
                    this.reportDbDao.insert(db);
                    valueMapping.put(originalId, dbId);
                    valueMapping.put(originalDbCode, db.getDbCode());
                    String dbFieldKey = "jimu_report_db_field_list" + originalId;
                    if (dataJson.containsKey((Object)dbFieldKey)) {
                        String dbFieldDecode = dataJson.getString(dbFieldKey);
                        String dbFieldListJsonString = URLDecoder.decode(dbFieldDecode, "UTF-8");
                        List dbFieldList = JSONObject.parseArray((String)dbFieldListJsonString, JmReportDbField.class);
                        for (JmReportDbField dbField : dbFieldList) {
                            dbField.setId(String.valueOf(SnowflakeIdWorker.generateId()));
                            dbField.setJimuReportDbId(dbId);
                            dbField.setCreateBy(userName);
                            dbField.setCreateTime(new Date());
                            this.dbFieldDao.insert(dbField);
                            String dictCode = this.a(dataJson, dbField.getDictCode());
                            if (!StringUtils.isNotBlank((CharSequence)dictCode)) continue;
                            dbField.setDictCode(dictCode);
                            this.dbFieldDao.update(dbField);
                        }
                    }
                    if (!dataJson.containsKey((Object)(dbParamKey = "jimu_report_db_param" + originalId))) continue;
                    String dbParamDecode = dataJson.getString(dbParamKey);
                    String dbParamListJsonString = URLDecoder.decode(dbParamDecode, "UTF-8");
                    List dbParamFieldList = JSONObject.parseArray((String)dbParamListJsonString, JmReportDbParam.class);
                    for (JmReportDbParam dbParam : dbParamFieldList) {
                        String dbParamId = String.valueOf(SnowflakeIdWorker.generateId());
                        dbParam.setId(dbParamId);
                        dbParam.setJimuReportHeadId(dbId);
                        dbParam.setCreateBy(userName);
                        dbParam.setCreateTime(new Date());
                        this.dbParamDao.insert(dbParam);
                        String dictCode = this.a(dataJson, dbParam.getDictCode());
                        if (!StringUtils.isNotBlank((CharSequence)dictCode)) continue;
                        dbParam.setDictCode(dictCode);
                        this.dbParamDao.update(dbParam);
                    }
                }
            }
        }
    }

    private String a(JSONObject dataJson, String dictCode) {
        try {
            JimuReportDict reportDict;
            String key = "jimu_dict" + dictCode;
            if (StringUtils.isNotBlank((CharSequence)dictCode) && dataJson.containsKey((Object)key) && OkConvertUtils.isEmpty(reportDict = this.dictService.getByCode(dictCode))) {
                String userName = this.jimuTokenClient.getUsername();
                String tenantId = this.jimuTokenClient.getTenantId();
                String dictCodeDecode = dataJson.getString(key);
                String dictCodeJsonString = URLDecoder.decode(dictCodeDecode, "UTF-8");
                JimuReportDict dict = (JimuReportDict)JSONObject.parseObject((String)dictCodeJsonString).toJavaObject(JimuReportDict.class);
                String oldId = dict.getId();
                dict.setId(String.valueOf(SnowflakeIdWorker.generateId()));
                dict.setDictCode(dictCode);
                dict.setCreateBy(userName);
                dict.setCreateTime(new Date());
                dict.setTenantId(tenantId);
                this.dictService.save(dict);
                String dictItemlistStr = "jimu_dict_item" + oldId;
                String dictItemDecode = dataJson.getString(dictItemlistStr);
                String dictItemJsonString = URLDecoder.decode(dictItemDecode, "UTF-8");
                List dictItemList = JSONObject.parseArray((String)dictItemJsonString, JimuReportDictItem.class);
                dictItemList.forEach(dictItem -> {
                    dictItem.setId(String.valueOf(SnowflakeIdWorker.generateId()));
                    dictItem.setDictId(dict.getId());
                    dictItem.setCreateBy(userName);
                    dictItem.setCreateTime(new Date());
                    this.jimuDictItemService.save((JimuReportDictItem)dictItem);
                });
                return dict.getDictCode();
            }
        }
        catch (UnsupportedEncodingException e2) {
            a.error(e2.getMessage(), (Throwable)e2);
        }
        return "";
    }

    private String a(JmReportDb db, Map<String, String[]> mapReq) {
        String temp;
        block4: {
            temp = db.getDbDynSql().replace("\n", " ");
            boolean status = temp.contains("$");
            if (!status) break block4;
            List<JmReportDbParam> listJrdp = this.dbParamDao.list(db.getId());
            if (mapReq.size() > 0 && !mapReq.isEmpty()) {
                for (String key : mapReq.keySet()) {
                    Object[] keys = mapReq.get(key);
                    String mapStr = OkConvertUtils.join(keys, null, 0, keys.length);
                    temp = temp.replace("${" + key + "}", mapStr);
                }
            } else {
                for (JmReportDbParam jmReportDbParam : listJrdp) {
                    temp = temp.replace("${" + jmReportDbParam.getParamName() + "}", jmReportDbParam.getParamValue());
                }
            }
        }
        return temp;
    }

    private JSONObject a(JSONObject rowJson, Map<String, String> mapMore) {
        JSONObject rowJsonObject = new JSONObject(true);
        mapMore.forEach((k2, v) -> rowJsonObject.put(v, rowJson.get(k2)));
        mapMore.forEach((k2, v) -> rowJson.remove(k2));
        for (String row : rowJsonObject.keySet()) {
            rowJson.put(row, rowJsonObject.get((Object)row));
        }
        return rowJson;
    }

    private JSONObject b(JSONObject rowJson) {
        ArrayList<Integer> list = new ArrayList<Integer>();
        for (String row : rowJson.keySet()) {
            if (!OkConvertUtils.isNotEmpty(row) || "NaN".equals(row)) continue;
            list.add(Integer.parseInt(row));
        }
        Collections.sort(list);
        JSONArray jsonArray = new JSONArray();
        JSONObject rowJsonObject = new JSONObject(true);
        for (Integer integer : list) {
            JSONObject jsonObject = rowJson.getJSONObject(String.valueOf(integer));
            jsonArray.add((Object)jsonObject);
            rowJsonObject.put(String.valueOf(integer), (Object)jsonObject);
        }
        return rowJsonObject;
    }

    public static Map<String, Object> a(Map<String, Object> orgMap) {
        HashMap<String, Object> resultMap = new HashMap<String, Object>(5);
        if (orgMap == null || orgMap.isEmpty()) {
            return resultMap;
        }
        Set<String> keySet = orgMap.keySet();
        for (String key : keySet) {
            String newKey = key.toLowerCase();
            resultMap.put(newKey, orgMap.get(key));
        }
        return resultMap;
    }

    public static boolean a(Row row) {
        if (row == null) {
            return true;
        }
        for (int i2 = row.getFirstCellNum(); i2 < row.getLastCellNum(); ++i2) {
            Cell cell = row.getCell(i2);
            if (cell == null || cell.getCellTypeEnum() == CellType.BLANK) continue;
            return false;
        }
        return true;
    }

    @Override
    public List<JmReportDbParam> queryReportParam(String reportId) {
        return this.reportDao.queryReportParam(reportId);
    }

    @Override
    public List<QueryVO> getReportQueryInfo(String reportId, String params) {
        ArrayList<QueryVO> queryList = null;
        List<JmReportDb> dbList = this.reportDbDao.selectList(reportId);
        String token = this.jimuTokenClient.getToken();
        HashMap<String, Object> systemParam = new HashMap(5);
        if (OkConvertUtils.isNotEmpty(token)) {
            systemParam = this.jimuTokenClient.getUserInfo(token);
        }
        if (dbList != null && dbList.size() > 0) {
            queryList = new ArrayList<QueryVO>();
            HashSet<String> duplidateName = new HashSet<String>();
            ArrayList<String> nameList = new ArrayList<String>();
            HashSet<String> duplidateParam = new HashSet<String>();
            for (JmReportDb db : dbList) {
                List<JmReportDbParam> paramList;
                List<JmReportDbField> fieldList;
                String dbCode = db.getDbCode();
                String dbText = db.getDbChName();
                if ("4".equals(db.getDbType()) && OkConvertUtils.isNotEmpty(db.getJimuSharedSourceId())) {
                    JmReportDb dbDataByReportDbId = this.reportDbDao.getDbDataByShareReportId(db.getJimuSharedSourceId());
                    db.setId(dbDataByReportDbId.getId());
                }
                if ((fieldList = this.dbFieldDao.listByDbId(db.getId())) != null && fieldList.size() > 0) {
                    for (JmReportDbField temp : fieldList) {
                        if (!JmConst.FIELD_IS_QUERY.equals(temp.getSearchFlag())) continue;
                        String name = temp.getFieldName();
                        if (nameList.contains(name)) {
                            duplidateName.add(name);
                        }
                        nameList.add(name);
                        String title = temp.getFieldText();
                        Integer mode = temp.getSearchMode();
                        String type = temp.getWidgetType();
                        QueryVO vo = new QueryVO(name, title, type, mode, dbCode, dbText);
                        String defValue = ExpressUtil.a(temp.getSearchValue(), mode, systemParam);
                        vo.setDefaultValue(defValue);
                        vo.setSort(temp.getOrderNum());
                        vo.setFormat(temp.getSearchFormat());
                        String realType = org.jeecg.modules.jmreport.desreport.util.i.e(type, temp.getSearchFormat());
                        vo.setRealType(realType);
                        List<JmDictModel> ls = this.queryQueryDictList(db, temp, null, params, 1);
                        vo.setDictList(ls);
                        vo.setDictCode(temp.getDictCode());
                        String extJson = temp.getExtJson();
                        this.b(vo, extJson);
                        this.a(vo, extJson);
                        queryList.add(vo);
                    }
                }
                if ((paramList = this.dbParamDao.querySearchParam(db.getId())) == null || paramList.size() <= 0) continue;
                for (JmReportDbParam param : paramList) {
                    String type;
                    String name;
                    if (!JmConst.FIELD_IS_QUERY.equals(param.getSearchFlag()) || duplidateParam.contains(name = param.getParamName())) continue;
                    duplidateParam.add(name);
                    String title = param.getParamTxt();
                    String dictCode = param.getDictCode();
                    Integer mode = param.getSearchMode();
                    if (mode == null) {
                        mode = 1;
                    }
                    if ((type = param.getWidgetType()) == null || "".equals(type)) {
                        type = "String";
                    }
                    QueryVO vo = new QueryVO(name, title, type, mode, dbCode, dbText);
                    String defValue = ExpressUtil.a(param.getParamValue(), mode, systemParam);
                    defValue = this.a(param.getSearchFormat(), params, defValue, type, name, mode);
                    vo.setDefaultValue(defValue);
                    vo.setParamSearch(true);
                    vo.setSort(param.getOrderNum());
                    vo.setFormat(param.getSearchFormat());
                    String realType = org.jeecg.modules.jmreport.desreport.util.i.e(type, param.getSearchFormat());
                    vo.setRealType(realType);
                    List<JmDictModel> ls = this.dictService.queryDictListByCode(dictCode, name, null, db.getDbSource(), param.getExtJson(), 1, false);
                    vo.setDictList(ls);
                    vo.setDictCode(param.getDictCode());
                    String extJson = param.getExtJson();
                    this.b(vo, extJson);
                    this.a(vo, extJson);
                    queryList.add(vo);
                }
            }
            if (queryList.size() > 0) {
                for (QueryVO vo : queryList) {
                    if (!duplidateName.contains(vo.getName())) continue;
                    vo.setDuplicate(true);
                }
            }
        }
        if (queryList != null && queryList.size() > 0) {
            Collections.sort(queryList);
        }
        return queryList;
    }

    private void a(QueryVO vo, String extJson) {
        if (OkConvertUtils.isNotEmpty(extJson)) {
            JSONObject jsonObject = JSONObject.parseObject((String)extJson);
            Object required = jsonObject.get((Object)"required");
            if (null != required) {
                vo.setRequired(Boolean.valueOf(required.toString()));
            } else {
                vo.setRequired(false);
            }
        }
    }

    public List<Map<String, String>> a(String id) {
        List<JmReportDbParam> paramList = this.dbParamDao.querySearchParam(id);
        ArrayList<Map<String, String>> list = new ArrayList<Map<String, String>>();
        for (JmReportDbParam dbParam : paramList) {
            HashMap<String, String> map = new HashMap<String, String>(5);
            String paramValue = dbParam.getParamValue();
            map.put("paramName", dbParam.getParamName());
            map.put("paramValue", paramValue);
            list.add(map);
        }
        return list;
    }

    private void b(QueryVO vo, String extJson) {
        if (OkConvertUtils.isNotEmpty(extJson)) {
            Object loadTreeByValue;
            JSONObject jsonObject = JSONObject.parseObject((String)extJson);
            Object loadTree = jsonObject.get((Object)"loadTree");
            HashMap<String, Object> systemParam = new HashMap(5);
            String token = this.jimuTokenClient.getToken();
            if (OkConvertUtils.isNotEmpty(token)) {
                systemParam = this.jimuTokenClient.getUserInfo(token);
            }
            if (OkConvertUtils.isNotEmpty(loadTree)) {
                String url = org.jeecg.modules.jmreport.desreport.util.i.a(loadTree.toString(), systemParam, this.jmBaseConfig.getApiBasePath());
                vo.setLoadTree(url);
            }
            if (OkConvertUtils.isNotEmpty(loadTreeByValue = jsonObject.get((Object)"loadTreeByValue"))) {
                String url = org.jeecg.modules.jmreport.desreport.util.i.a(loadTreeByValue.toString(), systemParam, this.jmBaseConfig.getApiBasePath());
                vo.setLoadTreeByValue(url);
            }
        }
    }

    private int c(String extJson) {
        JSONObject jsonObject;
        Object selectSearchPageSize;
        if (OkConvertUtils.isNotEmpty(extJson) && OkConvertUtils.isNotEmpty(selectSearchPageSize = (jsonObject = JSONObject.parseObject((String)extJson)).get((Object)"selectSearchPageSize"))) {
            return Integer.valueOf(selectSearchPageSize.toString());
        }
        return 10;
    }

    @Override
    public List<JmDictModel> queryQueryDictList(JmReportDb db, JmReportDbField temp, String text, String params, Integer pageNo) {
        boolean flag;
        String dictCode = temp.getDictCode();
        String type = temp.getWidgetType();
        List<JmDictModel> ls = null;
        Integer mode = temp.getSearchMode();
        boolean bl = flag = mode != null && (3 == mode || 4 == mode);
        if (dictCode != null && !"".equals(dictCode)) {
            ls = this.dictService.queryDictListByCode(dictCode, temp.getFieldName(), text, db.getDbSource(), temp.getExtJson(), pageNo, false);
        } else if (flag) {
            // empty if block
        }
        return ls;
    }

    private void c(List<JmDictModel> dictCodeByDb) {
        for (JmDictModel dictModel : dictCodeByDb) {
            int length = dictModel.getValue().length();
            if (length <= 19) continue;
            String value = dictModel.getValue();
            dictModel.setValue(value.substring(0, 19));
            dictModel.setText(value.substring(0, 19));
        }
    }

    @Override
    public List<JmDictModel> getDictListByCode(JmReportDbField dbField, String dbSource) {
        String dictCode = dbField.getDictCode();
        List<JmDictModel> ls = null;
        if (dictCode.toLowerCase().indexOf("select") >= 0 && dictCode.toLowerCase().indexOf("from") >= 0) {
            boolean dataSourceSafe;
            boolean bl = dataSourceSafe = this.jmBaseConfig.getFirewall() != null ? this.jmBaseConfig.getFirewall().getDataSourceSafe() : false;
            if (dataSourceSafe && OkConvertUtils.isEmpty(dbSource)) {
                throw new JimuReportException("\u5b89\u5168\u6a21\u5f0f\u4e0b\uff0c\u5b57\u5178\u4e0d\u5141\u8bb8\u4f7f\u7528\u5e73\u53f0\u6570\u636e\u6e90\uff08\u8bf7\u914d\u7f6e\u6570\u636e\u6e90\uff09\uff01");
            }
            try {
                Map<String, Object> systemParam = this.jimuTokenClient.getUserInfo(this.jimuTokenClient.getToken());
                dictCode = org.jeecg.modules.jmreport.desreport.util.i.b(dictCode, systemParam);
                SqlInjectionUtil.specialFilterContentForOnlineReport(dictCode);
            }
            catch (Exception e2) {
                throw new JimuReportException(1001, "\u5b57\u5178\u914d\u7f6e\u9519\u8bef\uff1a" + e2.getMessage());
            }
            if (OkConvertUtils.isNotEmpty(dbSource)) {
                List<Map<String, Object>> list = this.jmReportDbSourceService.isFileDataSource(dbSource) ? this.jmreportNoSqlService.findListByCalcite(dbSource, dictCode, new HashMap<String, Object>(4)) : this.jmreportDynamicDbUtil.b(dbSource, dictCode, (Map<String, Object>)new HashMap<String, Object>(5));
                ls = this.a(list);
            } else {
                ls = this.reportDao.queryDictBySql(dictCode);
            }
        } else {
            ls = this.dictService.queryDictItemsByCode(dictCode);
        }
        return ls;
    }

    @Override
    public JSONObject addChart(String chartType) {
        JSONObject chartObj = null;
        try {
            String jsonPath = "static/jmreport/desreport_/chartjson/" + chartType + ".json";
            ClassPathResource classPathResource = new ClassPathResource(jsonPath);
            byte[] bytes = FileCopyUtils.copyToByteArray((InputStream)classPathResource.getInputStream());
            String json = new String(bytes, "UTF-8");
            chartObj = JSON.parseObject((String)json);
        }
        catch (IOException e2) {
            e2.printStackTrace();
        }
        return chartObj;
    }

    @Override
    public JimuReport excelCreate(JimuReport design) {
        Date now = new Date();
        design.setDelFlag(org.jeecg.modules.jmreport.common.constant.a.b);
        design.setUpdateTime(now);
        if (OkConvertUtils.isNotEmpty(design.getId())) {
            design.setUpdateBy(design.getCreateBy());
            this.reportDao.update(design);
        } else {
            design.setCreateTime(now);
            this.reportDao.insert(design);
        }
        return design;
    }

    @Override
    public Result<JimuReport> show(String id, String params, List<String> dbCode) {
        JSONObject paramsJson = new JSONObject();
        boolean onlyPageData = false;
        if (OkConvertUtils.isNotEmpty(params)) {
            paramsJson = JSON.parseObject((String)params);
            onlyPageData = "1".equals(paramsJson.getString("onlyPageData"));
        }
        a.debug("============EXCEL JSON\u6570\u636e\u67e5\u8be2==========");
        JimuReport design = this.reportDao.get(id);
        JSONObject jsonStrJson = design.getJsonStrJson();
        a.debug("==== begin \u521d\u59cb\uff0c\u914d\u7f6e\u7684json\u5b57\u7b26\u4e32===" + design.getJsonStrJson());
        jsonStrJson = this.d(jsonStrJson);
        this.a(paramsJson, jsonStrJson);
        Map<String, Object> dataList = this.getDataById(design, paramsJson, onlyPageData, dbCode);
        this.b(jsonStrJson, dataList);
        design.setDataList(dataList);
        a.debug("==== end \u5904\u7406\u540e\uff0c\u914d\u7f6e\u7684json\u5b57\u7b26\u4e32===" + design.getJsonStrJson());
        jsonStrJson = ReportUtil.a(dataList, jsonStrJson);
        JSONObject replaceParams = (JSONObject)dataList.get("replaceParams");
        jsonStrJson = ReportUtil.a(jsonStrJson, replaceParams);
        design.setJsonStrJson(jsonStrJson);
        RenderInfo renderInfo = new RenderInfo(design);
        if (null != design.getSubmitForm() && 1 == design.getSubmitForm()) {
            renderInfo.setStrategyName(c.class.getSimpleName());
        } else {
            renderInfo.setStrategyName(org.jeecg.modules.jmreport.desreport.render.a.a.b.class.getSimpleName());
        }
        JimuReport jimuReportResult = this.a(renderInfo);
        JSONObject jsonStrData = jimuReportResult.getJsonStrJson();
        Result<JimuReport> result = Result.OK();
        String errorMsg = ExpressUtil.a(jsonStrData);
        if (OkConvertUtils.isNotEmpty(errorMsg)) {
            result.setMessage(errorMsg);
        }
        this.a(id, jsonStrData, dataList);
        this.c(jsonStrData);
        jimuReportResult.setJsonStrJson(jsonStrData);
        result.setResult(jimuReportResult);
        d.remove();
        return result;
    }

    private void c(JSONObject jsonObject) {
        Map<String, String> cache = d.get();
        if (null == cache || cache.isEmpty()) {
            return;
        }
        d.set(cache);
        JSONObject rowsObj = jsonObject.getJSONObject("rows");
        Map<String, String> finalCache = cache;
        rowsObj.forEach((rowKey, rowObj) -> {
            JSONObject cellsObj;
            if (rowObj instanceof JSONObject && null != (cellsObj = ((JSONObject)rowObj).getJSONObject("cells"))) {
                cellsObj.forEach((cellKey, cellObj) -> {
                    JSONObject cell;
                    if (cellObj instanceof JSONObject && "base64Img".equals((cell = (JSONObject)cellObj).getString("display"))) {
                        String key = cell.getString("text");
                        cell.put("text", finalCache.get(key));
                    }
                });
            }
        });
    }

    private JSONObject d(JSONObject jsonObject) {
        Map<String, String> cache = d.get();
        if (null == cache) {
            cache = new HashMap<String, String>();
        }
        d.set(cache);
        JSONObject rowsObj = jsonObject.getJSONObject("rows");
        Map<String, String> finalCache = cache;
        rowsObj.forEach((rowKey, rowObj) -> {
            JSONObject cellsObj;
            if (rowObj instanceof JSONObject && null != (cellsObj = ((JSONObject)rowObj).getJSONObject("cells"))) {
                cellsObj.forEach((cellKey, cellObj) -> {
                    String cellText;
                    JSONObject cell;
                    if (cellObj instanceof JSONObject && "base64Img".equals((cell = (JSONObject)cellObj).getString("display")) && OkConvertUtils.isNotEmpty(cellText = cell.getString("text")) && cellText.startsWith("data:image/")) {
                        String cacheKey = rowKey + "_" + cellKey;
                        finalCache.put(cacheKey, cell.getString("text"));
                        cell.put("text", (Object)cacheKey);
                    }
                });
            }
        });
        return jsonObject;
    }

    private void a(JSONObject paramsJson, JSONObject tempJson) {
        Integer pageSize;
        JSONObject rpBar;
        if (paramsJson.containsKey((Object)"jmViewFirstLoad") && String.valueOf(1).equals(paramsJson.getString("jmViewFirstLoad")) && tempJson.containsKey((Object)"rpbar") && (rpBar = tempJson.getJSONObject("rpbar")).containsKey((Object)"pageSize") && (pageSize = rpBar.getInteger("pageSize")) != null && !"".equals(pageSize)) {
            paramsJson.put("pageSize", (Object)pageSize);
        }
    }

    private void b(JSONObject json, Map<String, Object> map) {
        JSONArray arr;
        if (json.containsKey((Object)"completeBlankRowList") && (arr = json.getJSONArray("completeBlankRowList")).size() > 0) {
            for (String key : map.keySet()) {
                int restRow;
                Object obj;
                Integer completeBlankRow;
                JSONObject configJson = null;
                for (int i2 = 0; i2 < arr.size(); ++i2) {
                    JSONObject temp = arr.getJSONObject(i2);
                    if (!temp.getString("db").equals(key)) continue;
                    configJson = temp;
                    break;
                }
                if (configJson == null || (completeBlankRow = configJson.getInteger("rows")) == null || completeBlankRow <= 0 || !((obj = map.get(key)) instanceof ReportDbInfo)) continue;
                ReportDbInfo temp = (ReportDbInfo)obj;
                List<Map<String, Object>> list = temp.getList();
                int len = list.size();
                JSONObject defaultRow = new JSONObject();
                if (list == null) {
                    list = new ArrayList<Map<String, Object>>();
                } else if (len != 0) {
                    Map<String, Object> map1 = list.get(0);
                    for (String k2 : map1.keySet()) {
                        defaultRow.put(k2, (Object)"");
                    }
                }
                if ((restRow = len % completeBlankRow) <= 0 && len != 0) continue;
                for (int blankRow = completeBlankRow - restRow; blankRow > 0; --blankRow) {
                    list.add((Map<String, Object>)defaultRow);
                }
            }
        }
    }

    private JimuReport a(RenderInfo renderInfo) {
        if (OkConvertUtils.isNotEmpty(this.renderHandlerMap)) {
            for (org.jeecg.modules.jmreport.desreport.render.handler.a renderHandler : this.renderHandlerMap.values()) {
                if (!renderHandler.a(renderInfo)) continue;
                JimuReport jimuReport = renderInfo.getReport();
                JSONObject jsonObject = jimuReport.getJsonStrJson();
                JSONArray zonedEditList = this.a(renderInfo, jsonObject, jimuReport);
                renderHandler.b(renderInfo);
                JimuReport result = renderHandler.c(renderInfo);
                this.a(zonedEditList, result, renderHandler, renderInfo, jsonObject, jimuReport);
                if (OkConvertUtils.isNotEmpty(result)) {
                    return result;
                }
                Result.OK(renderInfo.getReport());
            }
        }
        return renderInfo.getReport();
    }

    private JSONArray a(RenderInfo renderInfo, JSONObject jsonObject, JimuReport jimuReport) {
        JSONArray zonedEditList = jsonObject.getJSONArray("zonedEditionList");
        if (OkConvertUtils.isNotEmpty(zonedEditList)) {
            JSONObject rows = jsonObject.getJSONObject("rows");
            for (Object zoned : zonedEditList) {
                JSONObject resultList = new JSONObject(true);
                JSONObject zonedObj = (JSONObject)zoned;
                Integer startRowIndex = zonedObj.getInteger("sri");
                Integer endRowIndex = zonedObj.getInteger("eri");
                Integer startCellIndex = zonedObj.getInteger("sci");
                Integer endCellIndex = zonedObj.getInteger("eci");
                if (startRowIndex >= 0) {
                    for (int r = startRowIndex.intValue(); r <= endRowIndex; ++r) {
                        JSONObject rowObj = rows.getJSONObject("" + r);
                        if (!OkConvertUtils.isNotEmpty(rowObj)) continue;
                        JSONObject result = new JSONObject(true);
                        for (int c2 = startCellIndex.intValue(); c2 <= endCellIndex; ++c2) {
                            JSONObject cellObj = rowObj.getJSONObject("cells");
                            if (!OkConvertUtils.isNotEmpty(cellObj)) continue;
                            JSONObject cell = cellObj.getJSONObject("" + c2);
                            result.put("" + c2, (Object)cell);
                            cellObj.remove((Object)("" + c2));
                        }
                        JSONObject newCellObj = new JSONObject(true);
                        newCellObj.put("cells", (Object)result);
                        resultList.put("" + r, (Object)newCellObj);
                    }
                }
                zonedObj.put("jsons", (Object)JSONUtils.toJSONString((Object)resultList));
            }
            jsonObject.put("rows", (Object)rows);
            jimuReport.setJsonStrJson(jsonObject);
            renderInfo.setReport(jimuReport);
        }
        renderInfo.setZonedEditionList(zonedEditList);
        return zonedEditList;
    }

    private void a(JSONArray zonedEditList, JimuReport jimuReportResult, org.jeecg.modules.jmreport.desreport.render.handler.a renderHandler, RenderInfo renderInfo, JSONObject jsonObject, JimuReport jimuReport) {
        if (OkConvertUtils.isNotEmpty(zonedEditList)) {
            JSONObject jsonObject1 = jimuReportResult.getJsonStrJson();
            JSONObject rows1 = jsonObject1.getJSONObject("rows");
            for (Object json : zonedEditList) {
                JSONObject zonedObj = (JSONObject)json;
                String jsons = zonedObj.getString("jsons");
                Integer startRowIndex = zonedObj.getInteger("sri");
                Integer endRowIndex = zonedObj.getInteger("eri");
                JimuReport newJimuReport = new JimuReport();
                BeanUtils.copyProperties((Object)jimuReport, (Object)newJimuReport);
                JSONObject newJsonObj = newJimuReport.getJsonStrJson();
                newJsonObj.put("rows", (Object)jsons);
                newJimuReport.setJsonStrJson(newJsonObj);
                renderInfo.setReport(newJimuReport);
                renderHandler.b(renderInfo);
                JimuReport newResult = renderHandler.c(renderInfo);
                JSONObject jsonObject2 = jimuReportResult.getJsonStrJson();
                JSONObject rows2 = jsonObject2.getJSONObject("rows");
                if (!OkConvertUtils.isNotEmpty(rows2)) continue;
                for (Map.Entry ent : rows2.entrySet()) {
                    String objKey = ent.getKey().toString();
                    Object row = ent.getValue();
                    if (!(row instanceof JSONObject)) continue;
                    JSONObject currentRow = (JSONObject)row;
                    JSONObject cells = currentRow.getJSONObject("cells");
                    JSONObject check = rows1.getJSONObject(objKey);
                    if (OkConvertUtils.isNotEmpty(check) && check.containsKey((Object)"cells")) {
                        check.getJSONObject("cells").putAll((Map)cells);
                        continue;
                    }
                    rows1.put(objKey, row);
                }
                jsonObject.put("rows", (Object)rows1);
                jimuReport.setJsonStrJson(jsonObject);
                renderInfo.setReport(jimuReport);
            }
        }
    }

    private void a(String reportId, JSONObject data, Map<String, Object> dataList) {
        List<Object> hiddenCols;
        List<Object> hiddenRows;
        JSONObject rows = data.getJSONObject("rows");
        if (OkConvertUtils.isEmpty(rows)) {
            return;
        }
        JSONObject newRows = new JSONObject();
        JSONObject hiddenRowsAndCols = data.getJSONObject("hidden");
        if (null != hiddenRowsAndCols) {
            JSONArray hiddenRowsJson = hiddenRowsAndCols.getJSONArray("rows");
            hiddenRows = null != hiddenRowsJson && !hiddenRowsJson.isEmpty() ? hiddenRowsJson.stream().filter(Objects::nonNull).map(Object::toString).map(hiddenRange -> {
                ArrayList<Integer> tempHiddenRows = new ArrayList<Integer>();
                if (null != hiddenRange && hiddenRange.contains(":")) {
                    String[] rangeSplit = hiddenRange.split(":");
                    int begin = Integer.parseInt(rangeSplit[0]);
                    int end = Integer.parseInt(rangeSplit[1]);
                    for (int i2 = begin; i2 <= end; ++i2) {
                        tempHiddenRows.add(i2);
                    }
                }
                return tempHiddenRows;
            }).flatMap(Collection::stream).distinct().collect(Collectors.toList()) : new ArrayList();
            JSONArray hiddenColsJson = hiddenRowsAndCols.getJSONArray("cols");
            hiddenCols = null != hiddenColsJson && !hiddenColsJson.isEmpty() ? hiddenColsJson.stream().filter(Objects::nonNull).map(Object::toString).map(hiddenRange -> {
                ArrayList<Integer> tempHiddenCols = new ArrayList<Integer>();
                if (null != hiddenRange && hiddenRange.contains(":")) {
                    String[] rangeSplit = hiddenRange.split(":");
                    int begin = Integer.parseInt(rangeSplit[0]);
                    int end = Integer.parseInt(rangeSplit[1]);
                    for (int i2 = begin; i2 <= end; ++i2) {
                        tempHiddenCols.add(i2);
                    }
                }
                return tempHiddenCols;
            }).flatMap(Collection::stream).distinct().collect(Collectors.toList()) : new ArrayList();
            Map<String, Object> env = this.a(reportId, dataList);
            JSONObject conditions = hiddenRowsAndCols.getJSONObject("conditions");
            if (OkConvertUtils.isNotEmpty(conditions) && conditions.containsKey((Object)"rows")) {
                JSONObject rowsConditions = conditions.getJSONObject("rows");
                rowsConditions.forEach((hiddenRange, condition) -> {
                    Object res = ExpressUtil.i.execute(condition.toString(), env);
                    if (res instanceof Boolean && ((Boolean)res).booleanValue()) {
                        String[] rangeSplit = hiddenRange.split(":");
                        int begin = Integer.parseInt(rangeSplit[0]);
                        int end = Integer.parseInt(rangeSplit[1]);
                        for (int i2 = begin; i2 <= end; ++i2) {
                            hiddenRows.add(i2);
                        }
                    }
                });
            }
            if (OkConvertUtils.isNotEmpty(conditions) && conditions.containsKey((Object)"cols")) {
                JSONObject colsConditions = conditions.getJSONObject("cols");
                colsConditions.forEach((hiddenRange, condition) -> {
                    Object res = ExpressUtil.i.execute(condition.toString(), env);
                    if (res instanceof Boolean && ((Boolean)res).booleanValue()) {
                        String[] rangeSplit = hiddenRange.split(":");
                        int begin = Integer.parseInt(rangeSplit[0]);
                        int end = Integer.parseInt(rangeSplit[1]);
                        for (int i2 = begin; i2 <= end; ++i2) {
                            hiddenCols.add(i2);
                        }
                    }
                });
            }
        } else {
            hiddenCols = new ArrayList();
            hiddenRows = new ArrayList();
        }
        if (!hiddenCols.isEmpty()) {
            JSONObject cols = data.getJSONObject("cols");
            JSONObject newCols = new JSONObject();
            cols.forEach((colKey, col) -> {
                Integer newCellKey = null;
                try {
                    newCellKey = Integer.parseInt(colKey);
                }
                catch (NumberFormatException numberFormatException) {
                    // empty catch block
                }
                if (OkConvertUtils.isNotEmpty(newCellKey)) {
                    int cellKeyInt = Integer.parseInt(colKey);
                    for (Integer hiddenCelKey : hiddenCols) {
                        if (cellKeyInt > hiddenCelKey) {
                            newCellKey = newCellKey - 1;
                            continue;
                        }
                        if (cellKeyInt != hiddenCelKey) continue;
                        return;
                    }
                    newCols.put("" + newCellKey, col);
                }
            });
            data.put("cols", (Object)newCols);
        }
        rows.forEach((rowKey, row) -> {
            if (!(row instanceof JSONObject)) {
                return;
            }
            if (rowKey.equals("cells")) {
                return;
            }
            int newRowKey = 0;
            try {
                newRowKey = Integer.parseInt(rowKey);
            }
            catch (NumberFormatException e) {
                a.warn(e.getMessage(), (Throwable)e);
                return;
            }
            if (!hiddenRows.isEmpty()) {
                for (Integer hiddenRowKey : hiddenRows) {
                    int rowKeyInt = Integer.parseInt(rowKey);
                    if (rowKeyInt > hiddenRowKey) {
                        --newRowKey;
                        continue;
                    }
                    if (rowKeyInt != hiddenRowKey) continue;
                    return;
                }
            }
            JSONObject cells = ((JSONObject)row).getJSONObject("cells");
            JSONObject newCells = new JSONObject();
            cells.forEach((cellKey, cellObj) -> {
                JSONObject cell;
                Integer hidden;
                int newCellKey = Integer.parseInt(cellKey);
                if (!hiddenCols.isEmpty()) {
                    for (Integer hiddenCelKey : hiddenCols) {
                        int cellKeyInt = Integer.parseInt(cellKey);
                        if (cellKeyInt > hiddenCelKey) {
                            --newCellKey;
                            continue;
                        }
                        if (cellKeyInt != hiddenCelKey) continue;
                        return;
                    }
                }
                if (cellObj instanceof JSONObject && null != (hidden = (cell = (JSONObject)cellObj).getInteger("hidden")) && hidden == 1) {
                    cell.put("text", (Object)" ");
                    cell.remove((Object)"fillForm");
                }
                newCells.put("" + newCellKey, cellObj);
            });
            ((JSONObject)row).put("cells", (Object)newCells);
            newRows.put(String.valueOf(newRowKey), row);
        });
        data.put("rows", (Object)newRows);
    }

    @NotNull
    private Map<String, Object> a(String reportId, Map<String, Object> dataList) {
        HashMap<String, Object> env = new HashMap<String, Object>();
        dataList.forEach((key, dataObj) -> {
            if (dataObj instanceof ReportDbInfo) {
                JmReportDb jmReportDb = this.reportDbDao.getReportDb(reportId, (String)key);
                List<JmReportDbField> jmReportDbFields = this.dbFieldDao.listByDbId(jmReportDb.getId());
                if (OkConvertUtils.isNotEmpty(((ReportDbInfo)dataObj).getList())) {
                    Map<String, Object> dataMap = ((ReportDbInfo)dataObj).getList().get(0);
                    for (JmReportDbField jmReportDbField : jmReportDbFields) {
                        if (!OkConvertUtils.isNotEmpty(jmReportDbField) || !OkConvertUtils.isNotEmpty(jmReportDbField.getWidgetType()) || "String".equalsIgnoreCase(jmReportDbField.getWidgetType())) continue;
                        String val = (String)dataMap.get(jmReportDbField.getFieldName());
                        if (!"number".equalsIgnoreCase(jmReportDbField.getWidgetType()) || !OkConvertUtils.isNotEmpty(val) || !org.jeecg.modules.jmreport.desreport.util.i.m(val).booleanValue()) continue;
                        dataMap.put(jmReportDbField.getFieldName(), new BigDecimal(val));
                    }
                    env.put((String)key, dataMap);
                }
            }
        });
        return env;
    }

    /*
     * Enabled force condition propagation
     * Lifted jumps to return sites
     */
    @Override
    @Transactional(rollbackFor={Exception.class})
    public JimuReport saveReport(JSONObject json, HttpServletRequest request) {
        String userName = this.jimuTokenClient.getUsername(request);
        a.debug("============EXCEL JSON\u6570\u636e\u6b63\u5728\u4fdd\u5b58==========");
        String id = json.getString("excel_config_id");
        JimuReport design = new JimuReport();
        if (OkConvertUtils.isEmpty(id) && !json.containsKey((Object)"designerObj")) {
            design.setId(String.valueOf(SnowflakeIdWorker.generateId()));
            design.setIsRefresh(false);
            return design;
        }
        JSONObject jsonReport = json.getJSONObject("designerObj");
        if (jsonReport.containsKey((Object)"id") && OkConvertUtils.isEmpty(id = jsonReport.getString("id"))) {
            design.setId(String.valueOf(SnowflakeIdWorker.generateId()));
            design.setIsRefresh(false);
            return design;
        }
        design = this.reportDao.get(id);
        String jimRepName = "";
        String jimRepType = "0";
        Integer submitForm = 0;
        Integer updateCount = null;
        if (jsonReport != null) {
            jimRepName = jsonReport.getString("name");
            jimRepType = jsonReport.getString("type");
            if (OkConvertUtils.isEmpty(jimRepType)) {
                jimRepType = "0";
            }
            updateCount = jsonReport.getInteger("updateCount");
            submitForm = jsonReport.getInteger("submitForm");
            if (OkConvertUtils.isEmpty(submitForm)) {
                submitForm = 0;
            }
            json.remove((Object)"designerObj");
        }
        SimpleDateFormat df = new SimpleDateFormat("yyyyMMddHHmmss");
        String newsNo = df.format(new Date());
        if (design == null) {
            JimuReport report = new JimuReport();
            report.setId(id);
            report.setCode(newsNo);
            report.setViewCount(0L);
            report.setDelFlag(org.jeecg.modules.jmreport.common.constant.a.b);
            report.setTemplate(JmConst.TEMPLATE_FLAG_0);
            report.setJsonStrJson(json);
            report.setName(jimRepName);
            report.setType(jimRepType);
            report.setCreateBy(userName);
            report.setUpdateCount(org.jeecg.modules.jmreport.common.constant.a.b);
            Date now = new Date();
            report.setCreateTime(now);
            report.setUpdateTime(now);
            report.setSubmitForm(submitForm);
            json.remove((Object)"excel_config_id");
            this.reportDao.insert(report);
            design = new JimuReport();
            design.setIsRefresh(true);
            return design;
        } else {
            design.setName(jimRepName);
            design.setType(jimRepType);
            design.setUpdateBy(userName);
            design.setUpdateTime(new Date());
            design.setJsonStrJson(json);
            if ("created".equals(this.jmBaseConfig.getSaasMode()) && OkConvertUtils.isNotEmpty(this.jimuTokenClient.getToken())) {
                String username = this.jimuTokenClient.getUsername(request);
                if (!design.getCreateBy().equals(username)) throw new JimuReportException("\u4fdd\u5b58\u5931\u8d25\uff01");
                this.reportDao.update(design);
            } else {
                this.reportDao.update(design);
            }
            design.setIsRefresh(false);
        }
        return design;
    }

    @Override
    public void replaceDbCode(JmReportDb reportDb, List<Map<String, Object>> dataList) {
        String reportDbId = reportDb.getId();
        if (OkConvertUtils.isNotEmpty(reportDbId)) {
            List<JmReportDbField> list = this.dbFieldDao.listByDbIdNotNull(reportDbId);
            for (JmReportDbField dbfiled : list) {
                if (OkConvertUtils.isEmpty(dbfiled.getDictCode())) continue;
                List<JmDictModel> jmDictModels = null;
                Map<String, Object> systemParam = this.jimuTokenClient.getUserInfo(this.jimuTokenClient.getToken());
                String url = org.jeecg.modules.jmreport.desreport.util.i.a(dbfiled.getDictCode(), systemParam, this.jmBaseConfig.getApiBasePath());
                if (url.contains("http")) {
                    dbfiled.setDictCode(url);
                    jmDictModels = this.a(dbfiled);
                } else {
                    jmDictModels = this.getDictListByCode(dbfiled, reportDb.getDbSource());
                }
                String extJson = dbfiled.getExtJson();
                JSONObject jsonObject = JSONObject.parseObject((String)extJson);
                String dictionarySeparator = "";
                if (null != jsonObject && jsonObject.containsKey((Object)"dictSplit")) {
                    dictionarySeparator = jsonObject.getString("dictSplit");
                }
                this.a(dataList, dbfiled, jmDictModels, dictionarySeparator);
            }
        }
    }

    public void a(List<Map<String, Object>> dataList, JmReportDbField dbfiled, List<JmDictModel> jmDictModels, String dictionarySeparator) {
        for (Map<String, Object> map : dataList) {
            Object temp = map.get(dbfiled.getFieldName());
            String originalStr = temp == null ? null : temp.toString();
            List<Object> collect = new ArrayList();
            if (!OkConvertUtils.isNotEmpty(originalStr) || null == jmDictModels) continue;
            if (OkConvertUtils.isNotEmpty(dictionarySeparator)) {
                String[] originalSplit = originalStr.split(dictionarySeparator);
                StringBuilder dictTextBuilder = new StringBuilder();
                StringBuilder dictValueBuilder = new StringBuilder();
                String[] stringArray = originalSplit;
                int n = stringArray.length;
                for (int i2 = 0; i2 < n; ++i2) {
                    String original;
                    String finalOriginal = original = stringArray[i2];
                    String value = original;
                    collect = jmDictModels.stream().filter(modal -> original.equals(modal.getValue())).collect(Collectors.toList());
                    if (collect.size() > 0) {
                        finalOriginal = ((JmDictModel)collect.get(0)).getText();
                        value = ((JmDictModel)collect.get(0)).getValue();
                    }
                    dictTextBuilder.append(finalOriginal).append(dictionarySeparator);
                    dictValueBuilder.append(value).append(dictionarySeparator);
                }
                if (!OkConvertUtils.isNotEmpty(dictTextBuilder.toString())) continue;
                map.replace(dbfiled.getFieldName(), dictTextBuilder.substring(0, dictTextBuilder.toString().lastIndexOf(dictionarySeparator)));
                map.put(dbfiled.getFieldName() + "_dictValue", dictValueBuilder.substring(0, dictValueBuilder.toString().lastIndexOf(dictionarySeparator)));
                continue;
            }
            if (OkConvertUtils.isNotEmpty(originalStr)) {
                collect = jmDictModels.stream().filter(modal -> originalStr.equals(modal.getValue())).collect(Collectors.toList());
            }
            if (collect.size() <= 0) continue;
            map.replace(dbfiled.getFieldName(), ((JmDictModel)collect.get(0)).getText());
            map.put(dbfiled.getFieldName() + "_dictValue", ((JmDictModel)collect.get(0)).getValue());
        }
    }

    @Override
    public List<JimuReport> getReportByUser(String username, String reportId, String tenantId) {
        return this.reportDao.getReportByUser(username, reportId, tenantId);
    }

    @Override
    public JSONObject getCharData(String reportId, String charId, String params, String token) {
        JSONObject newObject = new JSONObject();
        JimuReport report = this.reportDao.get(reportId);
        JSONObject jsonObject = report.getJsonStrJson();
        Object chartList = jsonObject.get((Object)"chartList");
        JSONObject charObject = new JSONObject();
        if (null != chartList) {
            JSONArray charArray = JSONArray.parseArray((String)chartList.toString());
            for (int i2 = 0; i2 < charArray.size(); ++i2) {
                Object layerId = charArray.getJSONObject(i2).get((Object)"layer_id");
                if (null == layerId || !charId.equals(layerId.toString())) continue;
                charObject = charArray.getJSONObject(i2);
            }
        }
        if (null != charObject) {
            Object config = charObject.get((Object)"config");
            Object extData = charObject.get((Object)"extData");
            newObject.put("config", config);
            newObject.put("extData", extData);
            if (null != extData) {
                JSONObject extDataObject = JSONObject.parseObject((String)extData.toString());
                String dbCode = String.valueOf(extDataObject.get((Object)"dbCode"));
                String charData = this.a(reportId, dbCode, params, token);
                newObject.put("dataList", (Object)charData);
                return newObject;
            }
        }
        return null;
    }

    @Override
    public JimuReport getById(String id) {
        return this.reportDao.get(id);
    }

    @Override
    public Integer updateById(JimuReport rp) {
        return this.reportDao.update(rp);
    }

    @Override
    public int updateViewCount(String id) {
        return this.reportDao.updateViewCount(id);
    }

    private String a(String reportId, String dbCode, String params, String token) {
        JmReportDb jmReportDb = this.reportDbDao.getReportDb(reportId, dbCode);
        JSONArray jsonArray = JSONArray.parseArray((String)params);
        HashMap<String, Object> map = new HashMap<String, Object>(5);
        JSONObject jsonObject = new JSONObject();
        for (Object object : jsonArray) {
            if (!(object instanceof JSONObject)) continue;
            JSONObject json = JSONObject.parseObject((String)object.toString());
            for (String key : json.keySet()) {
                String value = json.getString(key);
                map.put(key, value);
                jsonObject.put(key, (Object)value);
            }
        }
        if (jmReportDb.getDbType().equals("0")) {
            HashMap<String, Object> sqlParamsMap = new HashMap<String, Object>(5);
            String dbParamType = "jdbc";
            if (OkConvertUtils.isEmpty(jmReportDb.getDbSource())) {
                dbParamType = "minidao";
            }
            String baseSql = this.getBaseSql(jmReportDb, jsonObject, sqlParamsMap, dbParamType);
            ArrayList<Map<String, Object>> dataLs = new ArrayList();
            if (OkConvertUtils.isNotEmpty(jmReportDb.getDbSource())) {
                try {
                    dataLs = this.jmreportDynamicDbUtil.b(jmReportDb.getDbSource(), baseSql, (Map<String, Object>)sqlParamsMap);
                }
                catch (Exception e2) {
                    a.warn(e2.getMessage(), (Throwable)e2);
                }
            } else {
                dataLs = this.reportDbDao.selectListBySql(baseSql, sqlParamsMap);
            }
            this.replaceDbCode(jmReportDb, dataLs);
            return this.b(dataLs);
        }
        a.debug("\u62a5\u8868API getCharData(\u83b7\u53d6\u56fe\u8868\u6570\u636e)");
        JSONObject requestParam = new JSONObject();
        String dbApi = jmReportDb.getApiUrl();
        dbApi = FreeMarkerUtils.a(dbApi, map);
        dbApi = dbApi.replace("'", "");
        jmReportDb.setApiUrl(dbApi);
        Map apiData = this.getApiData(jmReportDb, token, requestParam);
        Object data = apiData.get("dataList");
        if (OkConvertUtils.isNotEmpty(data)) {
            this.replaceDbCode(jmReportDb, (List)data);
            return String.valueOf(data);
        }
        return null;
    }

    private void a(JmReportDb reportDb, String sql, String condition, List<JmExpression> expList, Map<String, Object> sqlParamsMap) {
        for (JmExpression exp : expList) {
            if (!reportDb.getDbCode().equals(exp.getDbCode())) continue;
            String callSql = org.jeecg.modules.jmreport.desreport.util.i.f(sql);
            if (OkConvertUtils.isNotEmpty(callSql)) {
                String dbTextByCall = this.a(callSql, reportDb.getDbSource(), exp, sqlParamsMap);
                if (!OkConvertUtils.isNotEmpty(dbTextByCall)) continue;
                exp.setValue(dbTextByCall);
                continue;
            }
            if ("sqlserver".equals(reportDb.getDbSourceType().toLowerCase()) && !sql.toUpperCase().contains("CONVERT")) {
                try {
                    sql = MiniDaoUtil.removeOrderBy((String)sql);
                }
                catch (Exception e2) {
                    e2.printStackTrace();
                }
            }
            String expFullSql = exp.getFullSql(sql, condition);
            if (OkConvertUtils.isEmpty(reportDb.getDbSource())) {
                JmExpBacker backer = this.reportDao.queryExpValue(expFullSql, sqlParamsMap);
                exp.setValue(backer == null ? "" : backer.getAskey());
                continue;
            }
            Map map = new HashMap(5);
            try {
                map = (Map)this.jmreportDynamicDbUtil.a(reportDb.getDbSource(), expFullSql, sqlParamsMap);
            }
            catch (Exception e3) {
                a.warn(e3.getMessage(), (Throwable)e3);
            }
            exp.setValue(map.get("askey") == null ? "" : map.get("askey").toString());
        }
    }

    private String a(String callSql, String dbKey, JmExpression exp, Map<String, Object> sqlParamsMap) {
        List<Map<String, Object>> pageList = this.jmreportDynamicDbUtil.c(dbKey, callSql, sqlParamsMap);
        if (OkConvertUtils.isNotEmpty(pageList)) {
            pageList = ReportUtil.a(pageList);
            ArrayList<String> list = new ArrayList<String>();
            for (Map<String, Object> map : pageList) {
                Object value;
                if (!map.containsKey(exp.getField()) || !OkConvertUtils.isNotEmpty(value = map.get(exp.getField()))) continue;
                list.add(value.toString());
            }
            String expression = this.d(exp.getType().toUpperCase()) + String.join((CharSequence)",", list) + ")";
            String execute = ExpressUtil.a(expression, null);
            if (OkConvertUtils.isNotEmpty(execute)) {
                return execute.toString();
            }
            return "";
        }
        return "";
    }

    private String d(String type) {
        String expression = "";
        if (JmExpression.EXP_TYPES[0].equals(type)) {
            expression = "=sum(";
        } else if (JmExpression.EXP_TYPES[1].equals(type)) {
            expression = "=max(";
        } else if (JmExpression.EXP_TYPES[2].equals(type)) {
            expression = "=min(";
        } else if (JmExpression.EXP_TYPES[3].equals(type)) {
            expression = "=average(";
        }
        return expression;
    }

    private String b(String sql, String fieldConditionString, String groupField, String dbType) {
        if (OkConvertUtils.isNotEmpty(fieldConditionString) || OkConvertUtils.isNotEmpty(groupField) && org.jeecg.modules.jmreport.dyndb.util.b.c(dbType)) {
            sql = "select * from (" + (String)sql + ") jeecg_rp_temp ";
            if (OkConvertUtils.isNotEmpty(fieldConditionString)) {
                sql = (String)sql + " where " + fieldConditionString;
            }
            if (OkConvertUtils.isNotEmpty(groupField) && org.jeecg.modules.jmreport.dyndb.util.b.c(dbType)) {
                sql = (String)sql + " order by jeecg_rp_temp." + groupField;
            }
        }
        if (OkConvertUtils.isNotEmpty(groupField) && !org.jeecg.modules.jmreport.dyndb.util.b.c(dbType)) {
            a.debug("\u83b7\u53d6sql\u8bed\u53e5,\u4e3a\u5206\u7ec4\u5b57\u6bb5\u589e\u52a0orderBy[before]:{}", sql);
            if (o.s.matcher((CharSequence)sql).find()) {
                SimpleSqlProcessor simpleSqlProcessor = new SimpleSqlProcessor();
                sql = simpleSqlProcessor.addOrderBy((String)sql, groupField, true);
            } else {
                sql = MiniDaoUtil.addOrderBy((String)sql, (String)groupField, (boolean)true);
            }
            a.debug("\u83b7\u53d6sql\u8bed\u53e5,\u4e3a\u5206\u7ec4\u5b57\u6bb5\u589e\u52a0orderBy[after]:{}", sql);
        }
        a.debug("\u6700\u7ec8\u6267\u884c\u7684sql:{}", sql);
        return sql;
    }

    private String a(JmReportDb reportDb, JSONObject queryJson, Map<String, Object> sqlParamsMap, String dbParamType) {
        JmReportDataSource dataSource;
        String dbCode = reportDb.getDbCode();
        String dbSourceType = reportDb.getDbSourceType();
        if (OkConvertUtils.isNotEmpty(reportDb.getDbSource()) && !"FILES".equals(dbSourceType) && (dataSource = this.jimuReportDataSourceDao.get(reportDb.getDbSource())) != null) {
            dbSourceType = MiniDaoUtil.getDbType((String)dataSource.getDbUrl());
        }
        List<JmReportDbField> fieldList = this.dbFieldDao.listByDbIdFlag(reportDb.getId());
        String fieldConditionString = null;
        if (fieldList != null && fieldList.size() > 0) {
            StringBuffer conditionSql = new StringBuffer();
            boolean izExitEnd = false;
            for (JmReportDbField dbField : fieldList) {
                izExitEnd = org.jeecg.modules.jmreport.desreport.util.i.a(dbCode, dbSourceType, dbField, queryJson, conditionSql, sqlParamsMap, dbParamType, izExitEnd);
            }
            fieldConditionString = conditionSql.toString();
        }
        return fieldConditionString;
    }

    @Override
    public String getBaseSql(JmReportDb jmReportDb, JSONObject paramJson, Map<String, Object> sqlParamsMap, String dbParamType) {
        List<JmReportDbParam> paramList;
        String dbId = jmReportDb.getId();
        String dbCode = jmReportDb.getDbCode();
        String sql = jmReportDb.getDbDynSql();
        HashMap resultMap = new HashMap(5);
        JSONObject queryJson = new JSONObject();
        ArrayList<String> paramNumber = new ArrayList<String>();
        if (sql.toLowerCase().contains("where") && ((paramList = this.dbParamDao.list(dbId)) != null || paramList.size() > 0)) {
            for (JmReportDbParam param : paramList) {
                Object paramName;
                Boolean izExitDaoFormat;
                String tempKey = param.getParamName();
                Object paramValue = "";
                if (param.getSearchFlag() == 1) {
                    paramValue = paramJson.get((Object)param.getParamName());
                    if (paramValue == null) {
                        paramValue = "";
                    }
                    queryJson.put(tempKey, paramValue);
                    paramJson.remove((Object)tempKey);
                } else {
                    queryJson.put(tempKey, (Object)param.getParamValue());
                    paramValue = param.getParamValue();
                }
                if (OkConvertUtils.isNotEmpty(param.getWidgetType()) && "number".equals(param.getWidgetType())) {
                    paramNumber.add(tempKey);
                }
                if ((izExitDaoFormat = t.a(OkConvertUtils.getString((String)(paramName = param.getParamName()), ""), sql)).booleanValue()) continue;
                if (sqlParamsMap.containsKey(paramName)) {
                    paramName = (String)paramName + org.jeecg.modules.jmreport.desreport.util.i.a(5);
                }
                if ("jdbc".equals(dbParamType)) {
                    sql = sql.replaceAll("'\\$\\{\\s*" + param.getParamName() + "\\s*}'", ":" + (String)paramName);
                    sql = sql.replaceAll("\\$\\{\\s*" + param.getParamName() + "\\s*}", ":" + (String)paramName);
                } else {
                    sql = sql.replaceAll("'\\$\\{\\s*" + param.getParamName() + "\\s*}'", ":sqlParamsMap." + (String)paramName);
                    sql = sql.replaceAll("\\$\\{\\s*" + param.getParamName() + "\\s*}", ":sqlParamsMap." + (String)paramName);
                }
                sqlParamsMap.put((String)paramName, paramValue);
            }
        }
        queryJson.putAll((Map)paramJson);
        sql = org.jeecg.modules.jmreport.desreport.util.i.l(sql);
        String token = this.jimuTokenClient.getToken();
        if (OkConvertUtils.isNotEmpty(token)) {
            Map<String, Object> systemParam = this.jimuTokenClient.getUserInfo(token);
            sql = org.jeecg.modules.jmreport.desreport.util.i.b(sql, systemParam);
        } else {
            sql = org.jeecg.modules.jmreport.desreport.util.i.b(sql, null);
        }
        HashMap<String, Object> paramMap = new HashMap<String, Object>(5);
        for (String key : queryJson.keySet()) {
            String value = queryJson.getString(key);
            if (OkConvertUtils.isEmpty(value)) {
                value = "";
            }
            value = ExpressUtil.a(value, null);
            paramMap.put(key, value);
            boolean izExitDaoFormat = t.a(OkConvertUtils.getString(key, ""), sql);
            if (sqlParamsMap.containsKey(key) && !izExitDaoFormat && OkConvertUtils.isNotEmpty(value)) {
                if (paramNumber.contains(key)) {
                    Object numberValue = org.jeecg.modules.jmreport.desreport.util.i.o(value);
                    sqlParamsMap.put(key, numberValue);
                } else {
                    sqlParamsMap.put(key, value);
                }
            }
            if (!izExitDaoFormat || !OkConvertUtils.isNotEmpty(value)) continue;
            SqlInjectionUtil.specialFilterContentForOnlineReport(value);
        }
        sql = FreeMarkerUtils.a(sql, paramMap);
        return sql;
    }

    @Override
    public Result<JmPage<JimuReport>> excelQuery(String type, String name, HttpServletRequest request, Integer pageNo, Integer pageSize, Boolean izFolder) {
        JimuReport report = new JimuReport();
        ArrayList<String> typeList = new ArrayList<String>();
        String parentId = "";
        if (OkConvertUtils.isNotEmpty(type) && !"0".equals(type)) {
            typeList.add(type);
        }
        if (OkConvertUtils.isNotEmpty(name)) {
            report.setName("%" + name + "%");
        }
        if ("created".equals(this.jmBaseConfig.getSaasMode())) {
            String userName = OkConvertUtils.getString(this.jimuTokenClient.getUsername(request), "\u83b7\u53d6\u4e0d\u5230\u7528\u6237\u8d26\u53f7");
            report.setCreateBy(userName);
        }
        if ("tenant".equals(this.jmBaseConfig.getSaasMode())) {
            String tenantId = OkConvertUtils.getString(this.jimuTokenClient.getTenantId(), "\u83b7\u53d6\u4e0d\u5230\u79df\u6237ID");
            report.setTenantId(tenantId);
        }
        if ("recycleBin".equals(type)) {
            report.setDelFlag(org.jeecg.modules.jmreport.common.constant.a.a);
        } else {
            report.setDelFlag(org.jeecg.modules.jmreport.common.constant.a.b);
        }
        report.setTemplate(JmConst.TEMPLATE_FLAG_0);
        String submitForm = request.getParameter("submitForm");
        if (OkConvertUtils.isNotEmpty(submitForm)) {
            report.setSubmitForm(OkConvertUtils.getInt(submitForm, 0));
        }
        MiniDaoPage<JimuReport> page = izFolder == false ? this.reportDao.pageList(report, pageNo, pageSize, null) : (OkConvertUtils.isNotEmpty(name) ? this.reportDao.pageList(report, pageNo, pageSize, null) : this.reportDao.pageList(report, pageNo, pageSize, typeList));
        JmPage<?> jmPage = org.jeecg.modules.jmreport.desreport.util.h.a(page);
        return Result.OK(jmPage);
    }

    @Override
    public Result<JmPage<JimuReport>> excelQueryByTemplate(String type, String name, HttpServletRequest request, Integer pageNo, Integer pageSize, Boolean izFolder) {
        JimuReport report = new JimuReport();
        ArrayList<String> typeList = new ArrayList<String>();
        if (OkConvertUtils.isNotEmpty(name)) {
            report.setName("%" + name + "%");
        }
        report.setDelFlag(org.jeecg.modules.jmreport.common.constant.a.b);
        report.setTemplate(JmConst.TEMPLATE_FLAG_1);
        MiniDaoPage<JimuReport> page = this.reportDao.pageList(report, pageNo, pageSize, typeList);
        JmPage<?> jmPage = org.jeecg.modules.jmreport.desreport.util.h.a(page);
        return Result.OK(jmPage);
    }

    public List<JmDictModel> a(JmReportDbField dbField) {
        return this.a(dbField.getDictCode(), dbField.getFieldName());
    }

    public List<JmDictModel> a(String apiUrl, String dbFieldName) {
        a.debug("\u62a5\u8868API getApiDictValue(\u83b7\u53d6api\u5b57\u5178)");
        a.debug("\u62a5\u8868API getApiDictValue(\u83b7\u53d6api\u5b57\u5178)\u539f\u59cbapi =" + (String)apiUrl);
        String token = this.jimuTokenClient.getToken();
        Map<String, Object> systemParam = this.jimuTokenClient.getUserInfo(token);
        apiUrl = org.jeecg.modules.jmreport.desreport.util.i.a((String)apiUrl, systemParam, this.jmBaseConfig.getApiBasePath());
        if (((String)apiUrl).contains("'")) {
            apiUrl = ((String)apiUrl).replace("'", "");
        }
        if (dbFieldName != null && !"".equals(dbFieldName)) {
            apiUrl = ((String)apiUrl).contains("?") ? (String)apiUrl + "&dictCode=" + dbFieldName : (String)apiUrl + "?dictCode=" + dbFieldName;
            apiUrl = (String)apiUrl + "&queryAll=true";
        }
        a.debug("\u62a5\u8868API getApiDictValue(\u83b7\u53d6api\u5b57\u5178)\u66ff\u6362\u53c2\u6570\u540e\u7684api =" + (String)apiUrl);
        try {
            String apiResult = org.jeecg.modules.jmreport.desreport.util.i.b((String)apiUrl, null);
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
        catch (Exception e2) {
            return null;
        }
    }

    public List<JmDictModel> a(JmReportDbField temp, List<Map<String, Object>> dataLs) {
        Integer searchFlag = temp.getSearchFlag();
        Integer searchMode = temp.getSearchMode();
        String fieldName = temp.getFieldName();
        if (org.jeecg.modules.jmreport.common.constant.a.V.equals(searchFlag) && !org.jeecg.modules.jmreport.common.constant.a.W.equals(searchMode)) {
            ArrayList<JmDictModel> list = new ArrayList<JmDictModel>();
            for (Map<String, Object> map : dataLs) {
                for (String key : map.keySet()) {
                    String value;
                    if (!key.toLowerCase().equals(fieldName) || !OkConvertUtils.isNotEmpty(value = String.valueOf(map.get(key)))) continue;
                    JmDictModel dictModel = new JmDictModel();
                    dictModel.setText(value);
                    dictModel.setValue(value);
                    list.add(dictModel);
                }
            }
            return list;
        }
        return null;
    }

    public List<JmDictModel> a(List<Map<String, Object>> dataLs) {
        ArrayList<JmDictModel> list = new ArrayList<JmDictModel>();
        for (Map<String, Object> map : dataLs) {
            JmDictModel dictModel = new JmDictModel();
            Object text = map.get("text");
            Object value = map.get("value");
            if (!OkConvertUtils.isNotEmpty(text) || !OkConvertUtils.isNotEmpty(value)) continue;
            dictModel.setText(text.toString());
            dictModel.setValue(value.toString());
            list.add(dictModel);
        }
        return list;
    }

    public String b(List<Map<String, Object>> list) {
        ArrayList<String> lists = new ArrayList<String>();
        for (Map<String, Object> map : list) {
            String s = JSONObject.toJSONString(map);
            lists.add(s.toLowerCase());
        }
        if (lists.size() > 0) {
            String s = ((Object)lists).toString();
            return s;
        }
        return null;
    }

    private ReportDbInfo a(JmReportDb db, JSONObject paramJson, List<Map<String, Object>> copyDataList) {
        String javaValue;
        ReportDbInfo info = new ReportDbInfo(db.getIsPage(), db.getIsList(), db.getDbType());
        String dbCode = db.getDbCode();
        HashMap<String, Object> param = new HashMap<String, Object>(5);
        List<JmReportDbParam> paramList = this.dbParamDao.list(db.getId());
        ArrayList<String> paramNameList = new ArrayList<String>();
        paramNameList.add("pageNo");
        paramNameList.add("pageSize");
        paramNameList.add("printAll");
        if (org.jeecg.modules.jmreport.desreport.util.i.a(paramList)) {
            for (JmReportDbParam temp : paramList) {
                paramNameList.add(temp.getParamName());
                String defValue = temp.getParamValue();
                if (defValue == null || "".equals(defValue)) continue;
                param.put(temp.getParamName(), defValue);
            }
        }
        for (String key : paramJson.keySet()) {
            Object obj = paramJson.get((Object)key);
            if (obj == null) continue;
            if (key.startsWith(dbCode)) {
                key = key.replace(dbCode + "__", "");
                param.put(key, obj);
                continue;
            }
            if (paramNameList.indexOf(key) < 0) continue;
            param.put(key, obj);
        }
        String javaType = db.getJavaType();
        IDataSetFactory factory = org.jeecg.modules.jmreport.desreport.util.i.d(javaType, javaValue = db.getJavaValue());
        if (factory == null) {
            return info;
        }
        JSONArray customSortFields = paramJson.getJSONArray("customTableTitleSorts");
        if (OkConvertUtils.isNotEmpty(customSortFields)) {
            param.put("customTableTitleSorts", customSortFields);
        }
        if (String.valueOf(1).equals(db.getIsPage())) {
            JmPage page = factory.createPageData(param);
            info.setList(page.getRecords());
            info.setTotal(page.getPages());
            info.setCount(page.getTotal());
        } else {
            List<Map<String, Object>> list = factory.createData(param);
            info.setList(list);
        }
        copyDataList = OkConvertUtils.deepCopy(info.getList());
        if (null != info.getList()) {
            List<Map<String, Object>> dataList2 = info.getList();
            this.replaceDbCode(db, dataList2);
            info.setList(dataList2);
        }
        return info;
    }

    private String a(String apiUrl, String condition, String paramStr) {
        if (OkConvertUtils.isNotEmpty(condition)) {
            apiUrl = ((String)apiUrl).contains("?") ? (String)apiUrl + "&" + paramStr : (String)apiUrl + "?" + paramStr;
        }
        return apiUrl;
    }

    @Override
    public JSONObject getApiRequestParams(JmReportDb db, Map<String, JSONObject> reportDbParams, String printAll, String groupField) {
        String value;
        List<JmReportDbParam> paramList;
        String[] pageArgNames;
        String dbCode = db.getDbCode();
        String apiUrl = db.getApiUrl();
        JSONObject dbParamJson = new JSONObject();
        JSONObject requestParam = new JSONObject();
        JSONObject sharedParams = reportDbParams.get("shared_query_param");
        JSONArray customSortFields = sharedParams.getJSONArray("customTableTitleSorts");
        if (OkConvertUtils.isNotEmpty(customSortFields)) {
            String customSortJsonStr = customSortFields.toJSONString();
            customSortJsonStr = URLEncoder.encode(customSortJsonStr);
            requestParam.put("customTableTitleSorts", (Object)customSortJsonStr);
        }
        JSONObject jsonObject = reportDbParams.get(dbCode);
        String isPage = db.getIsPage();
        for (String argName : pageArgNames = new String[]{"pageNo", "pageSize", "currentPageNo", "currentPageSize"}) {
            if (!sharedParams.containsKey((Object)argName)) continue;
            requestParam.put(argName, sharedParams.get((Object)argName));
        }
        if ("0".equals(isPage) || OkConvertUtils.isEmpty(isPage)) {
            requestParam.put("pageNo", (Object)1);
            requestParam.put("pageSize", (Object)10000);
        }
        if ("1".equals(isPage) && !requestParam.containsKey((Object)"pageSize")) {
            requestParam.put("pageSize", (Object)10);
        }
        if (org.jeecg.modules.jmreport.desreport.util.i.a(paramList = this.dbParamDao.list(db.getId()))) {
            for (JmReportDbParam param : paramList) {
                String name = param.getParamName();
                value = param.getParamValue();
                if (sharedParams.containsKey((Object)name)) {
                    value = sharedParams.getString(name);
                }
                if (jsonObject.containsKey((Object)name)) {
                    value = jsonObject.getString(name);
                }
                dbParamJson.put(name, (Object)value);
                requestParam.put(name, (Object)value);
            }
        }
        Iterator iter = dbParamJson.keySet().iterator();
        String apiMethod = db.getApiMethod();
        while (iter.hasNext()) {
            String paramName = (String)iter.next();
            value = dbParamJson.getString(paramName);
            if (apiUrl.indexOf(paramName) <= 0) continue;
            if (OkConvertUtils.isEmpty(value)) {
                value = "";
            }
            apiUrl = apiUrl.replace("'${" + paramName + "}'", value);
            apiUrl = apiUrl.replace("${" + paramName + "}", value);
            if (!"0".equals(apiMethod)) continue;
            requestParam.remove((Object)paramName);
        }
        apiUrl = this.a(apiUrl, printAll, "printAll=true");
        apiUrl = this.a(apiUrl, groupField, "groupField=" + groupField);
        db.setApiUrl(apiUrl);
        JSONObject queryParam = reportDbParams.get(dbCode);
        for (String key : queryParam.keySet()) {
            requestParam.put(key, queryParam.get((Object)key));
        }
        return requestParam;
    }

    private Map<String, JSONObject> a(List<JmReportDb> dbList, JSONObject paramJson) {
        HashMap<String, JSONObject> map = new HashMap<String, JSONObject>(5);
        JSONObject sharedQueryParams = OkConvertUtils.jsonDeepClone(paramJson);
        for (JmReportDb db : dbList) {
            String dbCode = db.getDbCode();
            JSONObject json = new JSONObject();
            for (String key : paramJson.keySet()) {
                String keyPrefix;
                if (!key.startsWith(keyPrefix = dbCode + "__")) continue;
                String realKey = key.replace(keyPrefix, "");
                json.put(realKey, paramJson.get((Object)key));
                sharedQueryParams.remove((Object)key);
            }
            map.put(dbCode, json);
        }
        map.put("shared_query_param", sharedQueryParams);
        return map;
    }

    public void a(Exception e2) {
        a.warn(e2.getMessage(), (Throwable)e2);
        if (e2.getMessage().contains("bad SQL grammar")) {
            throw new JimuReportException("SQL\u8bed\u6cd5\u9519\u8bef,\u8bf7\u67e5\u770b\u540e\u53f0\u65e5\u5fd7");
        }
        throw new JimuReportException(e2.getMessage());
    }

    @Override
    public String getDbSql(JmReportDb reportDb, JSONObject paramObject, JSONObject paramJson, List<JmExpression> expList, String groupField, Map<String, Object> sqlParamsMap, String dbParamType) {
        String dbType;
        int length;
        String[] codeAndFieldArray;
        String baseSql = this.getBaseSql(reportDb, paramObject, sqlParamsMap, dbParamType);
        SqlInjectionUtil.specialFilterContentForOnlineReport(reportDb.getDbSource(), baseSql);
        String fieldConditionString = this.a(reportDb, paramJson, sqlParamsMap, dbParamType);
        this.a(reportDb, baseSql, fieldConditionString, expList, sqlParamsMap);
        String realGroupField = null;
        boolean isNoSql = this.jmReportDbSourceService.isNoSql(reportDb.getDbSource());
        boolean isCallProcedure = OkConvertUtils.isNotEmpty(org.jeecg.modules.jmreport.desreport.util.i.f(baseSql));
        if (OkConvertUtils.isNotEmpty(groupField) && !isCallProcedure && !isNoSql && (codeAndFieldArray = groupField.split("\\.")).length == (length = 2) && reportDb.getDbCode().equals(codeAndFieldArray[0])) {
            realGroupField = codeAndFieldArray[1];
        }
        if (OkConvertUtils.isEmpty(dbType = reportDb.getDbSourceType())) {
            String dbSource = reportDb.getDbSource();
            dbType = org.jeecg.modules.jmreport.common.util.e.b(dbSource);
        }
        String executeSql = this.b(baseSql, fieldConditionString, realGroupField, dbType);
        executeSql = this.a(reportDb, executeSql, paramJson, dbType);
        return executeSql;
    }

    private String a(JmReportDb reportDb, String sql, JSONObject paramJson, String dbType) {
        JSONArray customSortFields = paramJson.getJSONArray("customTableTitleSorts");
        if (OkConvertUtils.isEmpty(customSortFields)) {
            return sql;
        }
        boolean isSqlserver = org.jeecg.modules.jmreport.dyndb.util.b.c(dbType);
        for (Object o2 : customSortFields) {
            JSONObject customSortField;
            String dbCode;
            if (o2 == null || !(dbCode = (customSortField = (JSONObject)o2).getString("dbCode")).equals(reportDb.getDbCode())) continue;
            Object fieldName = customSortField.getString("field");
            String order = customSortField.getString("order");
            if ("cancel".equalsIgnoreCase(order)) continue;
            if (isSqlserver) {
                fieldName = "jeecg_rp_temp." + (String)fieldName;
            }
            sql = MiniDaoUtil.addOrderBy((String)sql, (String)fieldName, (boolean)"asc".equalsIgnoreCase(order));
        }
        return sql;
    }

    private List<Map<String, Object>> b(JmReportDb reportDb, JSONObject paramJson, List<Map<String, Object>> dataList) {
        JSONArray customSortFields = paramJson.getJSONArray("customTableTitleSorts");
        if (OkConvertUtils.isEmpty(customSortFields)) {
            return dataList;
        }
        ArrayList<d> sortColumns = new ArrayList<d>();
        for (Object o2 : customSortFields) {
            JSONObject customSortField;
            String dbCode;
            if (o2 == null || !(dbCode = (customSortField = (JSONObject)o2).getString("dbCode")).equals(reportDb.getDbCode())) continue;
            String fieldName = customSortField.getString("field");
            String order = customSortField.getString("order");
            if ("cancel".equalsIgnoreCase(order)) continue;
            d sortColumn = new d();
            sortColumn.setSort(order);
            sortColumn.setColumn(fieldName);
            sortColumns.add(sortColumn);
        }
        if (OkConvertUtils.isNotEmpty(sortColumns)) {
            RenderUtil.a(dataList, sortColumns);
        }
        return dataList;
    }

    @Override
    public void deleteById(String id) {
        this.dbFieldDao.deleteByJmReportId(id);
        this.dbParamDao.deleteByJmReportId(id);
        this.reportDbDao.deleteByJmReportId(id);
        this.jimuReportLinkDao.deleteByJmReportId(id);
        this.jimuReportShareDao.deleteByJmReportId(id);
        this.reportDao.deleteById(id);
    }

    @Override
    public List<Map<String, Object>> generateTestData(String fieldJson) {
        ArrayList<Map<String, Object>> list = new ArrayList<Map<String, Object>>();
        JSONArray array = JSONArray.parseArray((String)fieldJson);
        for (int i2 = 0; i2 < 10; ++i2) {
            HashMap<String, Object> map = new HashMap<String, Object>();
            for (Object fields : array) {
                String generateName;
                if (!OkConvertUtils.isNotEmpty(fields)) continue;
                JSONObject jsonObject = JSONObject.parseObject((String)fields.toString());
                String fieldName = jsonObject.getString("fieldName");
                String widgetType = jsonObject.getString("widgetType");
                Object generateData = GenerateTestDataEnum.b(fieldName);
                if (OkConvertUtils.isNotEmpty(generateData)) {
                    map.put(fieldName, generateData);
                    continue;
                }
                if ("string".equals(widgetType) || "richText".equals(widgetType)) {
                    generateName = i2 % 2 == 0 ? org.jeecg.modules.jmreport.desreport.util.testdata.a.getRandomBoyName() : org.jeecg.modules.jmreport.desreport.util.testdata.a.getRandomGirlName();
                    map.put(fieldName, generateName);
                    continue;
                }
                if ("number".equals(widgetType)) {
                    BigDecimal randomDecimal = org.jeecg.modules.jmreport.desreport.util.testdata.a.a((Integer)0, (Integer)100000);
                    map.put(fieldName, randomDecimal);
                    continue;
                }
                if ("date".equals(widgetType)) {
                    String randonTime = org.jeecg.modules.jmreport.desreport.util.testdata.a.getRandomTime();
                    map.put(fieldName, randonTime);
                    continue;
                }
                generateName = i2 % 2 == 0 ? org.jeecg.modules.jmreport.desreport.util.testdata.a.getRandomBoyName() : org.jeecg.modules.jmreport.desreport.util.testdata.a.getRandomGirlName();
                map.put(fieldName, generateName);
            }
            list.add(map);
        }
        return list;
    }

    @Override
    public Integer getCount() {
        return this.reportDao.getCount(null);
    }

    @Override
    public Integer getSubmitFormCount() {
        return this.reportDao.getCount(1);
    }

    @Override
    public boolean izAllowDesignAndView(HttpServletRequest request) {
        String[] roles = this.jimuTokenClient.getRoles(request);
        return org.jeecg.modules.jmreport.common.util.e.a(roles, JmConst.ALLOW_DESIGN_AND_VIEW_ROLE);
    }

    @Override
    public boolean izAllowView(HttpServletRequest request) {
        String[] roles = this.jimuTokenClient.getRoles(request);
        return org.jeecg.modules.jmreport.common.util.e.a(roles, JmConst.ALLOW_VIEW_ROLE);
    }

    @Override
    @Transactional(rollbackFor={Exception.class})
    public void clearRecycleBin(HttpServletRequest request) {
        String username = "";
        String tenantId = "";
        if ("created".equals(this.jmBaseConfig.getSaasMode())) {
            username = this.jimuTokenClient.getUsername(request);
        } else if ("tenant".equals(this.jmBaseConfig.getSaasMode())) {
            tenantId = this.jimuTokenClient.getTenantId();
        }
        List<String> categoryIds = this.jimuReportCategoryDao.selectDelReportIds(username, tenantId);
        if (!CollectionUtils.isEmpty(categoryIds)) {
            throw new JimuReportException("\u6e05\u7a7a\u56de\u6536\u7ad9\u65f6\uff0c\u4e0d\u5141\u8bb8\u5b58\u5728\u6587\u4ef6\u5939\uff01");
        }
        List<String> reportIds = this.reportDao.selectDelReportIds(username, tenantId);
        if (!CollectionUtils.isEmpty(reportIds)) {
            this.dbFieldDao.deleteByJmReportIds(reportIds);
            this.dbParamDao.deleteByJmReportIds(reportIds);
            this.reportDbDao.deleteByJmReportIds(reportIds);
            this.jimuReportLinkDao.deleteByJmReportIds(reportIds);
            this.jimuReportShareDao.deleteByJmReportIds(reportIds);
            this.reportDao.deleteByReportIds(reportIds);
        }
    }

    @Override
    @Transactional(rollbackFor={Exception.class})
    public JimuReport editEnhance(JSONObject json) {
        String cssStr = json.getString("cssStr");
        String jsStr = json.getString("jsStr");
        String id = json.getString("id");
        Integer updateCount = json.getInteger("updateCount");
        JimuReport rp = this.reportDao.get(id);
        if (rp == null) {
            throw new JimuReportException("\u62a5\u8868\u4e0d\u5b58\u5728!");
        }
        rp.setJsStr(jsStr);
        rp.setCssStr(cssStr);
        rp.setPyStr(json.getString("pyStr"));
        this.reportDao.update(rp);
        return rp;
    }

    @Override
    public void updateNameById(JimuReport report) {
        JimuReport jimuReport = this.reportDao.get(report.getId());
        if (null == jimuReport) {
            throw new JimuReportException("\u66f4\u65b0\u540d\u79f0\u5931\u8d25\uff0c\u672a\u627e\u5230\u62a5\u8868\u4fe1\u606f\uff01");
        }
        JimuReport jm = new JimuReport();
        jm.setId(report.getId());
        jm.setName(report.getName());
        this.updateById(jm);
    }

    private void a(JimuReportCategory reportCategory) {
        List<String> idList;
        if (null != reportCategory && !CollectionUtils.isEmpty(idList = this.jimuReportCategoryDao.getIdsByParentId(reportCategory.getId()))) {
            this.jimuReportCategoryDao.deleteBatch(idList);
            this.jimuReportCategoryDao.completelyDeleteByCategoryIds(idList);
            for (int i2 = 0; i2 < idList.size(); ++i2) {
                JimuReportCategory category = this.jimuReportCategoryDao.get(idList.get(i2));
                this.a(category);
            }
        }
    }

    private String a(String searchFormat, String params, String defValue, String type, String name, Integer mode) {
        JSONObject jsonObject;
        if (OkConvertUtils.isNotEmpty(params) && (jsonObject = JSONObject.parseObject((String)params)).containsKey((Object)name)) {
            if ("date".equals(type)) {
                if (OkConvertUtils.isEmpty(searchFormat)) {
                    searchFormat = "yyyy-MM-dd";
                }
                try {
                    String value = jsonObject.getString(name);
                    Date date = DateUtils.b(value, searchFormat);
                    defValue = DateUtils.b(date, searchFormat);
                }
                catch (ParseException e2) {
                    a.error("\u65e5\u671f\u683c\u5f0f\u5316\u5931\u8d25:{}", (Object)e2.getMessage(), (Object)e2);
                }
                return defValue;
            }
            return jsonObject.getString(name);
        }
        return defValue;
    }

    static {
        try {
            boolean bl = g = null != Class.forName("org.apache.jsp.designer.index_jsp");
            if (g) {
                ++f;
            }
        }
        catch (Throwable throwable) {
            g = false;
        }
        try {
            boolean bl = h = null != Class.forName("org.apache.jsp.designer.candidateUsersConfig_jsp");
            if (h) {
                ++f;
            }
        }
        catch (Throwable throwable) {
            h = false;
        }
        try {
            boolean bl = i = null != Class.forName("org.jeecg.modules.online.desform.entity.DesignForm");
            if (i) {
                ++f;
            }
        }
        catch (Throwable throwable) {
            i = false;
        }
        try {
            boolean bl = j = null != Class.forName("org.jeecg.modules.online.desform.service.IDesignFormAuthService");
            if (j) {
                ++f;
            }
        }
        catch (Throwable throwable) {
            j = false;
        }
        try {
            boolean bl = k = null != Class.forName("org.jeecg.modules.aspect.SysUserAspect");
            if (k) {
                ++f;
            }
        }
        catch (Throwable throwable) {
            k = false;
        }
        try {
            boolean bl = l = null != Class.forName("org.jeecg.modules.extbpm.listener.execution.ProcessEndListener");
            if (l) {
                ++f;
            }
        }
        catch (Throwable throwable) {
            l = false;
        }
        long l2 = 1728000000L;
        Runnable runnable = new Runnable(){

            @Override
            public void run() {
                while (true) {
                    try {
                        while (true) {
                            Thread.sleep(1728000000L);
                            if (f <= 2) {
                                Thread.sleep(787968000000L);
                                return;
                            }
                            String str1 = "";
                            ResourceBundle resourceBundle = null;
                            try {
                                String str = System.getProperty("user.dir") + File.separator + "config" + File.separator + org.jeecg.modules.jmreport.desreport.util.l.e();
                                BufferedInputStream bufferedInputStream = new BufferedInputStream(new FileInputStream(str));
                                resourceBundle = new PropertyResourceBundle(bufferedInputStream);
                                bufferedInputStream.close();
                            }
                            catch (IOException str) {
                                // empty catch block
                            }
                            if (resourceBundle == null) {
                                resourceBundle = ResourceBundle.getBundle(org.jeecg.modules.jmreport.desreport.util.l.d());
                            }
                            String str2 = resourceBundle.getString(org.jeecg.modules.jmreport.desreport.util.l.g());
                            byte[] newSourcepri_pub = org.jeecg.modules.jmreport.desreport.util.l.a(org.jeecg.modules.jmreport.desreport.util.l.i(), str2);
                            str2 = new String(newSourcepri_pub, "UTF-8");
                            String[] arrayOfString = str2.split("\\|");
                            if (str2.contains("--")) {
                                Thread.sleep(787968000000L);
                                return;
                            }
                            if (arrayOfString[1].equals(m.b())) continue;
                            System.out.println(org.jeecg.modules.jmreport.desreport.util.l.h() + m.b());
                            System.err.println(org.jeecg.modules.jmreport.desreport.util.k.d("9RUvZRL/eoRJhWiHinvL3IFhdT4m8hwt7o9OXN5JPAPcpelJxtgYL0/JESq9cif96ihcHzCZ5d7V6meXp1InTNjyffi6mPzwXLlrdruW38M=", "jm072"));
                            System.exit(0);
                        }
                    }
                    catch (Exception exception) {
                        System.err.println(org.jeecg.modules.jmreport.desreport.util.l.h() + m.b());
                        System.err.println(org.jeecg.modules.jmreport.desreport.util.k.d("RXPUfpgyxAmQAY+315PkFvzSFm7dkFSwselDafKC8PVxQOWwkRbJSXVlhZ3NyxTGfJJO9ES9iOmfXtI+mgMNTg==", "jm0156"));
                        System.exit(0);
                        continue;
                    }
                    break;
                }
            }
        };
        Thread thread = new Thread(runnable);
        thread.start();
    }
}
