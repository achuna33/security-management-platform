/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  com.alibaba.fastjson.JSON
 *  com.alibaba.fastjson.JSONArray
 *  com.alibaba.fastjson.JSONObject
 *  com.alibaba.fastjson.parser.Feature
 *  jakarta.servlet.ServletOutputStream
 *  jakarta.servlet.http.HttpServletRequest
 *  jakarta.servlet.http.HttpServletResponse
 *  lombok.Generated
 *  org.apache.commons.codec.binary.Base64
 *  org.apache.commons.lang3.ArrayUtils
 *  org.apache.commons.lang3.StringUtils
 *  org.apache.poi.xssf.streaming.SXSSFWorkbook
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.beans.factory.annotation.Autowired
 *  org.springframework.beans.factory.annotation.Value
 *  org.springframework.context.annotation.Lazy
 *  org.springframework.core.io.Resource
 *  org.springframework.http.HttpHeaders
 *  org.springframework.http.ResponseEntity
 *  org.springframework.util.AntPathMatcher
 *  org.springframework.util.CollectionUtils
 *  org.springframework.web.bind.annotation.CrossOrigin
 *  org.springframework.web.bind.annotation.DeleteMapping
 *  org.springframework.web.bind.annotation.GetMapping
 *  org.springframework.web.bind.annotation.PathVariable
 *  org.springframework.web.bind.annotation.PostMapping
 *  org.springframework.web.bind.annotation.RequestBody
 *  org.springframework.web.bind.annotation.RequestMapping
 *  org.springframework.web.bind.annotation.RequestMethod
 *  org.springframework.web.bind.annotation.RequestParam
 *  org.springframework.web.bind.annotation.ResponseBody
 *  org.springframework.web.bind.annotation.RestController
 *  org.springframework.web.multipart.MultipartFile
 *  org.springframework.web.multipart.MultipartHttpServletRequest
 *  org.springframework.web.servlet.HandlerMapping
 */
package org.jeecg.modules.jmreport.desreport.a;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.alibaba.fastjson.parser.Feature;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.text.DecimalFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Scanner;
import lombok.Generated;
import org.apache.commons.codec.binary.Base64;
import org.apache.commons.lang3.ArrayUtils;
import org.apache.commons.lang3.StringUtils;
import org.apache.poi.xssf.streaming.SXSSFWorkbook;
import org.jeecg.modules.jmreport.api.data.IDataSetFactory;
import org.jeecg.modules.jmreport.c.b.c;
import org.jeecg.modules.jmreport.common.annotation.JimuNoLoginRequired;
import org.jeecg.modules.jmreport.common.annotation.Logical;
import org.jeecg.modules.jmreport.common.annotation.RequiresRoles;
import org.jeecg.modules.jmreport.common.constant.JmConst;
import org.jeecg.modules.jmreport.common.expetion.JimuReportException;
import org.jeecg.modules.jmreport.common.util.OkConvertUtils;
import org.jeecg.modules.jmreport.common.util.SqlInjectionUtil;
import org.jeecg.modules.jmreport.common.util.e;
import org.jeecg.modules.jmreport.common.util.f;
import org.jeecg.modules.jmreport.common.util.g;
import org.jeecg.modules.jmreport.common.vo.JmDictModel;
import org.jeecg.modules.jmreport.common.vo.Result;
import org.jeecg.modules.jmreport.config.JmReportBaseConfig;
import org.jeecg.modules.jmreport.config.client.JmReportTokenClient;
import org.jeecg.modules.jmreport.config.firewall.service.SaasModeSecurityUtil;
import org.jeecg.modules.jmreport.config.oss.JmReportUploadConfig;
import org.jeecg.modules.jmreport.desreport.entity.JimuReport;
import org.jeecg.modules.jmreport.desreport.entity.JmReportDataSource;
import org.jeecg.modules.jmreport.desreport.entity.JmReportDb;
import org.jeecg.modules.jmreport.desreport.entity.JmReportDbField;
import org.jeecg.modules.jmreport.desreport.entity.JmReportDbParam;
import org.jeecg.modules.jmreport.desreport.handlers.JimuFileUploadHandler;
import org.jeecg.modules.jmreport.desreport.model.JmPage;
import org.jeecg.modules.jmreport.desreport.model.QueryVO;
import org.jeecg.modules.jmreport.desreport.model.ReportDbInfo;
import org.jeecg.modules.jmreport.desreport.service.IJimuReportDictService;
import org.jeecg.modules.jmreport.desreport.service.IJimuReportService;
import org.jeecg.modules.jmreport.desreport.service.IJmDesTemplateGenerateService;
import org.jeecg.modules.jmreport.desreport.service.IJmReportDbFieldService;
import org.jeecg.modules.jmreport.desreport.service.IJmReportDbParamService;
import org.jeecg.modules.jmreport.desreport.service.IJmReportDbService;
import org.jeecg.modules.jmreport.desreport.service.IJmReportDbSourceService;
import org.jeecg.modules.jmreport.desreport.service.IJmReportExportExcel;
import org.jeecg.modules.jmreport.desreport.service.IJmReportExportService;
import org.jeecg.modules.jmreport.desreport.service.IJmreportNoSqlService;
import org.jeecg.modules.jmreport.desreport.util.i;
import org.jeecg.modules.jmreport.desreport.util.n;
import org.jeecg.modules.jmreport.desreport.util.r;
import org.jeecg.modules.jmreport.dyndb.util.LocalCache;
import org.jeecg.modules.jmreport.dyndb.util.b;
import org.jeecg.modules.jmreport.dyndb.vo.JmreportDynamicDataSourceVo;
import org.jeecg.modules.jmreport.form.service.IJimuFormService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Lazy;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.util.AntPathMatcher;
import org.springframework.util.CollectionUtils;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.multipart.MultipartHttpServletRequest;
import org.springframework.web.servlet.HandlerMapping;

@RestController(value="designReportController")
@RequestMapping(value={"/jmreport"})
public class a {
    @Generated
    private static final Logger a = LoggerFactory.getLogger(a.class);
    @Value(value="classpath:static/jmreport/desreport_/js/config/excel.virtual.json")
    private Resource virtualJson;
    @Autowired
    private IJimuReportService jmReportDesignService;
    @Autowired
    private IJmReportDbService reportDbService;
    @Autowired
    private IJimuReportDictService jmReportDictService;
    @Autowired
    private IJmReportDbParamService jmReportDbParamService;
    @Autowired
    private IJmReportDbFieldService jmReportDbFieldService;
    @Autowired
    private IJmReportDbSourceService jmReportDbSourceService;
    @Autowired
    private IJmReportExportExcel exportExcel;
    @Autowired
    private JmReportTokenClient jimuTokenClient;
    @Autowired
    private JmReportUploadConfig jimuReportUploadConfig;
    @Autowired
    private JmReportBaseConfig jmBaseConfig;
    @Lazy
    @Autowired(required=false)
    private IJmreportNoSqlService jmreportNoSqlService;
    @Autowired
    private LocalCache localCache;
    @Autowired
    private org.jeecg.modules.jmreport.desreport.pdf.a.a.a baseExportPdf;
    @Autowired
    private IJmDesTemplateGenerateService desGenerateService;
    @Autowired
    private SaasModeSecurityUtil saasModeSecurityUtil;
    @Autowired
    IJimuFormService jmReportFormService;
    @Autowired
    JimuFileUploadHandler jimuFileUploadHandler;
    @Autowired
    private IJmReportExportService jmReportExportService;
    private static final String b = "apiSelectId";

    @RequestMapping(value={"/demo"})
    public void a(HttpServletRequest request, HttpServletResponse response) throws Exception {
        a.debug(" --- \u8fdb\u5165\u62a5\u8868\u8bbe\u8ba1\u5668demo --- ");
        HashMap content = new HashMap(5);
        this.a(request, response, content, "jmreport/desreport/demo.ftl");
    }

    @RequestMapping(value={"/list"})
    public void b(HttpServletRequest request, HttpServletResponse response) throws Exception {
        a.debug(" --- \u8fdb\u5165\u62a5\u8868\u8bbe\u8ba1\u5668\u5217\u8868\u5c55\u793a --- ");
        HashMap<String, String> content = new HashMap<String, String>(5);
        CharSequence[] roles = this.jimuTokenClient.getRoles(request);
        if (null != roles && roles.length > 0) {
            content.put("roleAuth", String.join((CharSequence)",", roles));
        } else {
            content.put("roleAuth", "");
            if (!this.jimuTokenClient.isTokenServiceImplemented()) {
                content.put("noTokenImpl", "true");
            }
        }
        this.a(request, response, content, "jmreport/desreport/list.ftl");
    }

    @PostMapping(value={"/excelCreate"})
    public Result<?> a(HttpServletRequest request, @RequestBody JimuReport design) {
        a.debug("============EXCEL\u6a21\u677f\u521b\u5efa/\u7f16\u8f91==========");
        try {
            String userName = this.jimuTokenClient.getUsername(request);
            design.setCreateBy(userName);
            design = this.jmReportDesignService.excelCreate(design);
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            return Result.error(e.getMessage());
        }
        return Result.OK(design);
    }

    @Deprecated
    @PostMapping(value={"/excelQueryName"})
    public Result<?> b(HttpServletRequest request, @RequestBody JimuReport design) {
        return Result.OK();
    }

    @PostMapping(value={"/editEnhance"})
    public Result<?> a(HttpServletRequest request, @RequestBody JSONObject json) {
        JimuReport report = this.jmReportDesignService.editEnhance(json);
        return Result.OK(report);
    }

    @GetMapping(value={"/excelQuery"})
    public Result<?> a(@RequestParam(name="reportType", required=false) String reportType, @RequestParam(name="name", required=false) String name, @RequestParam(name="pageNo", defaultValue="1") Integer pageNo, @RequestParam(name="pageSize", defaultValue="10") Integer pageSize, HttpServletRequest request) {
        a.debug("============EXCEL\u6a21\u677f\u67e5\u8be2==========");
        return this.jmReportDesignService.excelQuery(reportType, name, request, pageNo, pageSize, false);
    }

    @JimuNoLoginRequired
    @GetMapping(value={"/excelQueryByTemplate"})
    public Result<?> b(@RequestParam(name="reportType", required=false) String reportType, @RequestParam(name="name") String name, @RequestParam(name="pageNo", defaultValue="1") Integer pageNo, @RequestParam(name="pageSize", defaultValue="10") Integer pageSize, HttpServletRequest request) {
        return this.jmReportDesignService.excelQueryByTemplate(reportType, name, request, pageNo, pageSize, false);
    }

    @GetMapping(value={"/query/report/folder"})
    public Result<?> c(@RequestParam(name="reportType", required=false) String reportType, @RequestParam(name="name", required=false) String name, @RequestParam(name="pageNo", defaultValue="1") Integer pageNo, @RequestParam(name="pageSize", defaultValue="10") Integer pageSize, HttpServletRequest request) {
        a.debug("============EXCEL\u6a21\u677f\u67e5\u8be2==========");
        return this.jmReportDesignService.excelQuery(reportType, name, request, pageNo, pageSize, true);
    }

    @JimuNoLoginRequired
    @GetMapping(value={"/query/report/folder/template"})
    public Result<?> d(@RequestParam(name="reportType", required=false) String reportType, @RequestParam(name="name") String name, @RequestParam(name="pageNo", defaultValue="1") Integer pageNo, @RequestParam(name="pageSize", defaultValue="10") Integer pageSize, HttpServletRequest request) {
        return this.jmReportDesignService.excelQueryByTemplate(reportType, name, request, pageNo, pageSize, true);
    }

    @GetMapping(value={"/userinfo"})
    public Result<?> a(HttpServletRequest request) {
        Result result = Result.OK();
        String userName = this.jimuTokenClient.getUsername(request);
        result.setMessage(userName);
        return Result.OK(result);
    }

    public void c(HttpServletRequest request, HttpServletResponse response) throws Exception {
        a.debug(" --- \u8fdb\u5165\u62a5\u8868\u8bbe\u8ba1\u5668 --- ");
        HashMap content = new HashMap(5);
        this.a(request, response, content, "jmreport/desreport/index.ftl");
    }

    @RequestMapping(value={"/index/{id}"})
    public void a(@PathVariable(value="id") String id, HttpServletRequest request, HttpServletResponse response) throws Exception {
        a.debug(" --- \u8fdb\u5165\u62a5\u8868\u8bbe\u8ba1\u5668 --- ");
        HashMap<String, String> content = new HashMap<String, String>(5);
        if (OkConvertUtils.isNotEmpty(id)) {
            content.put("id", id);
        }
        Object path = "jmreport/desreport/index.ftl";
        a.info("\u8fdb\u5165\u8bbe\u8ba1\u5668\u9875\u9762\uff0cSaas\u6a21\u5f0f: " + this.jmBaseConfig.getSaasMode() + " ,\u767b\u5f55Token: " + this.jimuTokenClient.getToken());
        JimuReport report = this.jmReportDesignService.getById(id);
        Object customPrePath = this.jmBaseConfig.getCustomPrePath();
        if (OkConvertUtils.isNotEmpty(customPrePath) && !((String)customPrePath).startsWith("/")) {
            customPrePath = "/" + (String)customPrePath;
        }
        boolean allowDesignAndView = this.jmReportDesignService.izAllowDesignAndView(request);
        if ("created".equals(this.jmBaseConfig.getSaasMode()) && !allowDesignAndView) {
            String username = OkConvertUtils.getString(this.jimuTokenClient.getUsername(request), "\u83b7\u53d6\u4e0d\u5230\u7528\u6237\u8d26\u53f7");
            if (report != null && !username.equals(report.getCreateBy())) {
                path = "jmreport/desreport/authority.ftl";
                if (OkConvertUtils.isNotEmpty(customPrePath)) {
                    path = (String)customPrePath + "/" + (String)path;
                }
            }
        }
        if ("tenant".equals(this.jmBaseConfig.getSaasMode()) && !allowDesignAndView) {
            String tenantId = OkConvertUtils.getString(this.jimuTokenClient.getTenantId(), "\u83b7\u53d6\u4e0d\u5230\u79df\u6237ID");
            if (report != null && !tenantId.equals(report.getTenantId())) {
                path = "jmreport/desreport/authority.ftl";
                if (OkConvertUtils.isNotEmpty(customPrePath)) {
                    path = (String)customPrePath + "/" + (String)path;
                }
            }
        }
        this.a(request, response, content, (String)path);
    }

    @RequestMapping(value={"/view/{id}", "view/{id}/{type}/{jmRecordId}"})
    public void a(@PathVariable(value="id") String id, @PathVariable(name="type", required=false) String type, @PathVariable(name="jmRecordId", required=false) String jmRecordId, HttpServletRequest request, HttpServletResponse response) throws Exception {
        byte[] bytes;
        String str;
        Object[] split;
        a.info("viewPage:{}{}{}", new Object[]{id, type, jmRecordId});
        HashMap<String, Object> content = new HashMap<String, Object>(5);
        if (OkConvertUtils.isNotEmpty(id)) {
            content.put("id", id);
        }
        if (!i.b(request)) {
            response.setStatus(429);
            String decodedString = new String(java.util.Base64.getDecoder().decode("VG9vIG1hbnkgcmVxdWVzdHPvvIxQbGVhc2UgdXBncmFkZSB0aGUgY29tbWVyY2lhbCB2ZXJzaW9u77yB"), StandardCharsets.UTF_8);
            content.put("message", decodedString);
            this.a(request, response, content, "jmreport/desreport/error.ftl");
            return;
        }
        JimuReport jimuReport = this.jmReportDesignService.getById(id);
        Object shareToken = "";
        String link = request.getParameter("jmLink");
        if (OkConvertUtils.isNotEmpty(link) && ArrayUtils.isNotEmpty((Object[])(split = (str = new String(bytes = Base64.decodeBase64((String)link), StandardCharsets.UTF_8)).split("\\|\\|"))) && split.length == 2) {
            shareToken = split[0];
        }
        boolean izAllowView = this.jmReportDesignService.izAllowView(request);
        if (!(null != jimuReport && JmConst.TEMPLATE_FLAG_1.equals(jimuReport.getTemplate()) || !OkConvertUtils.isEmpty(shareToken) || izAllowView)) {
            this.saasModeSecurityUtil.rejectAccessSaasData(request, id);
        }
        content.put("shareToken", shareToken);
        content.put("token", this.jimuTokenClient.getToken(request));
        content.put("tenantId", this.jimuTokenClient.getTenantId());
        HttpHeaders customApiHeader = this.jimuTokenClient.customApiHeader();
        if (OkConvertUtils.isNotEmpty(customApiHeader)) {
            String customHeaderJsonStr = JSONObject.toJSONString((Object)customApiHeader.toSingleValueMap());
            content.put("customApiHeader", Base64.encodeBase64String((byte[])customHeaderJsonStr.getBytes(StandardCharsets.UTF_8)));
        }
        content.put("shareView", "0");
        content.put("enableSaveAsOpen", this.jmBaseConfig.getEnableSaveAsOpen());
        if (OkConvertUtils.isNotEmpty(this.jmBaseConfig.getExportTimeout())) {
            content.put("exportTimeout", this.jmBaseConfig.getExportTimeout().toString());
        }
        if (OkConvertUtils.isNotEmpty(type)) {
            content.put("pageType", type);
        }
        if (OkConvertUtils.isNotEmpty(jmRecordId)) {
            if (g.h(jmRecordId)) {
                byte[] decodedDataId = Base64.decodeBase64((String)jmRecordId);
                jmRecordId = new String(decodedDataId, StandardCharsets.UTF_8);
            }
            content.put("jmRecordId", jmRecordId);
        }
        this.a(request, response, content, "jmreport/desreport/view.ftl");
    }

    @RequestMapping(value={"/shareView/{id}", "/shareView/{id}/{type}/{jmRecordId}"})
    public void a(@PathVariable(value="id") String id, @PathVariable(name="type", required=false) String type, @PathVariable(name="jmRecordId", required=false) String jmRecordId, HttpServletResponse response, HttpServletRequest request) throws Exception {
        HashMap<String, Object> content = new HashMap<String, Object>(5);
        if (OkConvertUtils.isNotEmpty(id)) {
            content.put("id", id);
        }
        content.put("shareView", "1");
        String shareToken = "";
        if (OkConvertUtils.isNotEmpty(request.getParameter("shareToken"))) {
            shareToken = request.getParameter("shareToken");
        }
        content.put("shareToken", shareToken);
        content.put("token", this.jimuTokenClient.getToken(request));
        content.put("tenantId", this.jimuTokenClient.getTenantId());
        content.put("enableSaveAsOpen", this.jmBaseConfig.getEnableSaveAsOpen());
        if (OkConvertUtils.isNotEmpty(type)) {
            content.put("pageType", type);
        }
        if (OkConvertUtils.isNotEmpty(jmRecordId)) {
            if (g.h(jmRecordId)) {
                byte[] decodedDataId = Base64.decodeBase64((String)jmRecordId);
                jmRecordId = new String(decodedDataId, StandardCharsets.UTF_8);
            }
            content.put("jmRecordId", jmRecordId);
        }
        this.a(request, response, content, "jmreport/desreport/view.ftl");
    }

    @PostMapping(value={"/addViewCount/{id}"})
    public Result<?> a(@PathVariable(value="id") String id) {
        Integer i2 = this.jmReportDesignService.updateViewCount(id);
        boolean result = false;
        if (i2 > 0) {
            result = true;
        }
        return Result.OK("", result);
    }

    @GetMapping(value={"/checkParam/{id}"})
    public Result<List<JmReportDbParam>> b(@PathVariable(name="id") String id) {
        Result<List<JmReportDbParam>> res = new Result<List<JmReportDbParam>>();
        List<JmReportDbParam> ls = this.jmReportDesignService.queryReportParam(id);
        if (ls == null || ls.size() == 0) {
            res.setSuccess(false);
        } else {
            res.setSuccess(true);
            res.setResult(ls);
        }
        return res;
    }

    @GetMapping(value={"/show"})
    public Result<?> a(@RequestParam(name="id") String id, HttpServletRequest request) {
        a.info("--------\u8fdb\u5165show\u65b9\u6cd5-----------, id = " + id);
        String params = request.getParameter("params");
        try {
            return this.jmReportDesignService.show(id, params, null);
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            return Result.error(e.getMessage());
        }
    }

    @PostMapping(value={"/show"})
    public Result<?> a(@RequestBody JSONObject jsonObject, HttpServletRequest request) {
        String id = jsonObject.getString("id");
        a.debug("--------\u8fdb\u5165show\u65b9\u6cd5-----------, id = " + id);
        try {
            String params = jsonObject.getString("params");
            Result<JimuReport> showResp = this.jmReportDesignService.show(id, params, null);
            JimuReport report = showResp.getResult();
            JSONObject jsonStrJson = this.jmReportFormService.fillInRender(report, jsonObject);
            if (OkConvertUtils.isNotEmpty(jsonStrJson)) {
                report.setJsonStrJson(jsonStrJson);
            }
            return showResp;
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            return Result.error(e.getMessage());
        }
    }

    @PostMapping(value={"/save"})
    public Result<?> b(HttpServletRequest request, @RequestBody JSONObject json) {
        try {
            JimuReport design = this.jmReportDesignService.saveReport(json, request);
            return Result.OK(design);
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            return Result.error(OkConvertUtils.getString(e.getMessage(), "\u4fdd\u5b58\u5931\u8d25\uff01"));
        }
    }

    @GetMapping(value={"/get/{id}"})
    public Result<?> a(HttpServletRequest request, @PathVariable(value="id") String id) {
        a.debug("============EXCEL JSON\u6570\u636e\u67e5\u8be2==========");
        JimuReport design = this.jmReportDesignService.getById(id);
        return Result.OK(design);
    }

    @GetMapping(value={"/mockPieData"})
    public Result<?> a() {
        a.debug("============\u6a21\u62df\u56fe\u8868\u6570\u636e==========");
        ArrayList ls = new ArrayList();
        String[] typeArray = new String[]{"IE", "Safari", "Firefox", "Opera", "Chrome"};
        Random rd = new Random();
        for (String type : typeArray) {
            HashMap<String, Object> temp = new HashMap<String, Object>(5);
            temp.put("name", type);
            temp.put("value", rd.nextInt(1901) + 100);
            ls.add(temp);
        }
        return Result.OK(ls);
    }

    @GetMapping(value={"/mockChartData"})
    public Result<?> b() {
        a.debug("============\u6a21\u62df\u56fe\u8868\u6570\u636e2==========");
        ArrayList ls = new ArrayList();
        String[] typeArray = new String[]{"\u90ae\u4ef6\u8425\u9500", "\u8054\u76df\u5e7f\u544a", "\u89c6\u9891\u5e7f\u544a", "\u76f4\u63a5\u8bbf\u95ee", "\u641c\u7d22\u5f15\u64ce"};
        Random rd = new Random();
        int mockSize = 7;
        for (String type : typeArray) {
            HashMap<String, Object> temp = new HashMap<String, Object>(5);
            temp.put("name", type);
            ArrayList<Integer> numLs = new ArrayList<Integer>();
            for (int i2 = 0; i2 < mockSize; ++i2) {
                numLs.add(rd.nextInt(1901) + 100);
            }
            temp.put("data", numLs);
            ls.add(temp);
        }
        return Result.OK(ls);
    }

    @RequestMapping(value={"/getCount"}, method={RequestMethod.GET})
    public Result<Map> getCount() {
        Result<Map> result = new Result<Map>();
        try {
            HashMap<String, Integer> map = new HashMap<String, Integer>(5);
            Integer tableCount = this.jmReportDbSourceService.getTableNum();
            Integer reportCount = this.jmReportDesignService.getCount();
            map.put("tableCount", tableCount);
            map.put("reportCount", reportCount);
            result.setResult(map);
            result.setSuccess(true);
        }
        catch (JimuReportException e) {
            a.warn(e.getMessage(), (Throwable)e);
        }
        catch (SQLException e) {
            a.warn(e.getMessage(), (Throwable)e);
        }
        return result;
    }

    @PostMapping(value={"/upload"})
    public Result<?> d(HttpServletRequest request, HttpServletResponse response) {
        Result result = new Result();
        try {
            MultipartHttpServletRequest multipartRequest = (MultipartHttpServletRequest)request;
            MultipartFile multipartFile = multipartRequest.getFile("file");
            org.jeecg.modules.jmreport.desreport.util.c.a(multipartFile);
            String bizType = request.getParameter("bizType");
            if (OkConvertUtils.isEmpty(bizType)) {
                bizType = this.jimuReportUploadConfig.getUploadType();
            }
            String url = "";
            a.debug("\u6587\u4ef6\u4e0a\u4f20\u5f00\u59cb------------------------------uploadType  " + bizType);
            if ("alioss".equals(bizType)) {
                a.debug("\u8fdb\u5165OSS\u65b9\u6cd5----->CommonConstant.UPLOAD_TYPE_OSS  alioss");
                url = org.jeecg.modules.jmreport.common.util.a.b.a(multipartFile, "jimureport/images");
            } else if ("minio".equals(bizType)) {
                a.debug("\u8fdb\u5165MINIO\u65b9\u6cd5----->CommonConstant.UPLOAD_TYPE_MINIO  minio");
                url = org.jeecg.modules.jmreport.common.util.a.a.a(multipartFile, "jimureport/images");
            } else if ("local".equals(bizType)) {
                a.debug("\u8fdb\u5165LOCAL\u65b9\u6cd5----->CommonConstant.UPLOAD_TYPE_LOCAL local");
                url = this.jimuFileUploadHandler.a(multipartFile, "jimureport");
            }
            a.debug("\u6587\u4ef6\u4e0a\u4f20\u7ed3\u675f------------------------------\u8fd4\u56deurl", (Object)url);
            result.setMessage(url);
            result.setSuccess(true);
        }
        catch (JimuReportException jm) {
            throw jm;
        }
        catch (Exception e) {
            result.setSuccess(false);
            result.setMessage("");
            a.error(e.getMessage(), (Throwable)e);
        }
        return result;
    }

    /*
     * WARNING - Removed try catching itself - possible behaviour change.
     */
    @JimuNoLoginRequired
    @CrossOrigin
    @GetMapping(value={"/img/**"})
    public void e(HttpServletRequest request, HttpServletResponse response) {
        response.setContentType("image/jpeg;charset=utf-8");
        String imgPath = org.jeecg.modules.jmreport.desreport.a.a.f(request);
        try {
            imgPath = URLDecoder.decode(imgPath, "utf-8");
        }
        catch (UnsupportedEncodingException e) {
            a.error("\u56fe\u7247\u5730\u5740[" + imgPath + "]decode\u5931\u8d25", (Object)e.getMessage());
        }
        InputStream inputStream = null;
        OutputStream outputStream = null;
        try {
            int len;
            imgPath = imgPath.replace("..", "");
            if (imgPath.endsWith(",")) {
                imgPath = imgPath.substring(0, imgPath.length() - 1);
            }
            org.jeecg.modules.jmreport.desreport.util.c.a(imgPath);
            if (imgPath.startsWith("/jmreport/img")) {
                imgPath = imgPath.replaceFirst("/jmreport/img", "");
            } else if (imgPath.startsWith("/jmreport/img".substring(1))) {
                imgPath = imgPath.replaceFirst("/jmreport/img".substring(1), "");
            }
            String localPath = this.jimuReportUploadConfig.getPath().getUpload();
            Object imgurl = "";
            imgurl = imgPath.startsWith("/") ? localPath + imgPath : localPath + File.separator + imgPath;
            inputStream = new BufferedInputStream(new FileInputStream((String)imgurl));
            outputStream = response.getOutputStream();
            byte[] buf = new byte[1024];
            while ((len = inputStream.read(buf)) > 0) {
                outputStream.write(buf, 0, len);
            }
            response.flushBuffer();
        }
        catch (IOException e) {
            a.error("\u9884\u89c8\u56fe\u7247\u5931\u8d25" + e.getMessage(), (Throwable)e);
            try {
                response.flushBuffer();
            }
            catch (IOException e1) {
                e1.printStackTrace();
            }
        }
        finally {
            if (inputStream != null) {
                try {
                    inputStream.close();
                }
                catch (IOException e) {
                    a.error(e.getMessage(), (Throwable)e);
                }
            }
            if (outputStream != null) {
                try {
                    outputStream.close();
                }
                catch (IOException e) {
                    a.error(e.getMessage(), (Throwable)e);
                }
            }
        }
    }

    /*
     * WARNING - Removed try catching itself - possible behaviour change.
     */
    private String a(File file) {
        StringBuilder buffer = new StringBuilder();
        try (Scanner scanner = null;){
            scanner = new Scanner(file, "utf-8");
            while (scanner.hasNextLine()) {
                buffer.append(scanner.nextLine());
            }
        }
        return buffer.toString();
    }

    private void a(HttpServletRequest request, HttpServletResponse response, Map content, String viewName) throws Exception {
        try {
            a.debug(" JmReport Base Config JSON : {}", (Object)this.jmBaseConfig);
            content.put("base", request.getContextPath());
            if (this.jimuTokenClient != null && !StringUtils.isEmpty((CharSequence)this.jimuTokenClient.getToken(request))) {
                content.put("token", this.jimuTokenClient.getToken(request));
            }
            if (this.jimuTokenClient != null && !StringUtils.isEmpty((CharSequence)this.jimuTokenClient.getTenantId())) {
                content.put("tenantId", this.jimuTokenClient.getTenantId());
            }
            content.put("customPrePath", OkConvertUtils.getString(request.getAttribute("customPrePath"), ""));
            content.put("reportConfig", JSON.toJSONString((Object)this.jmBaseConfig));
            if (null != request.getSession() && OkConvertUtils.isNotEmpty(request.getSession().getAttribute("loginFrom"))) {
                content.put("loginFrom", request.getSession().getAttribute("loginFrom"));
            }
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            content.put("message", e.getMessage());
        }
        this.a(request, response, viewName, content);
    }

    private void a(HttpServletRequest httpServletRequest, HttpServletResponse httpServletResponse, String string, Map map) throws Exception {
        HttpServletRequest httpServletRequest2 = httpServletRequest;
        HttpServletResponse httpServletResponse2 = httpServletResponse;
        Object[] objectArray = new Object[]{httpServletRequest2, httpServletResponse2, string, map};
        c.getInstance().a("am1yZXBvcnQuZGVzcmVwb3J0LnRlbXBsYXRlLmNvbXBvbmVudHMuYmFyX3ZmX3NldHRpbmc=", "Y29tbW9uLnV0aWwuVmlld0ZyZWVtYXJrZXI=", "view", objectArray);
    }

    private static String f(HttpServletRequest request) {
        String path = (String)request.getAttribute(HandlerMapping.PATH_WITHIN_HANDLER_MAPPING_ATTRIBUTE);
        String bestMatchPattern = (String)request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
        return new AntPathMatcher().extractPathWithinPattern(bestMatchPattern, path);
    }

    @PostMapping(value={"/loadTable"})
    public Result<?> a(HttpServletRequest request, @RequestParam(value="dbSource") String dbKey, @RequestParam(name="pageNo", defaultValue="1") Integer pageNo, @RequestParam(name="pageSize", defaultValue="50") Integer pageSize) {
        JmreportDynamicDataSourceVo dbSource;
        a.debug("============\u52a0\u8f7d\u8868\u4fe1\u606floadTable()==========");
        if (OkConvertUtils.isNotEmpty(dbKey) && (dbSource = this.jmReportDbSourceService.getByDbKey(dbKey)) == null) {
            return Result.error("\u6570\u636e\u6e90\u4e0d\u5b58\u5728");
        }
        List<Map<String, Object>> tableList = this.reportDbService.loadDataSourceTable(dbKey);
        Map<String, Object> objectMap = n.a(tableList, pageNo, pageSize);
        return Result.OK(objectMap);
    }

    @RequiresRoles(value={"admin", "lowdeveloper", "dbadeveloper"}, logical=Logical.OR)
    @PostMapping(value={"/loadTableData"})
    public Result<?> a(@RequestBody JSONObject jsonObject) {
        JmreportDynamicDataSourceVo dbSource;
        boolean dataSourceSafe;
        a.debug("============\u52a0\u8f7d\u8868\u6570\u636e\u4fe1\u606floadTableData()==========");
        String dbKey = jsonObject.getString("dbSource");
        String tableName = jsonObject.getString("tableName");
        Integer pageNo = jsonObject.getInteger("pageNo");
        Integer pageSize = jsonObject.getInteger("pageSize");
        String sql = jsonObject.getString("sql");
        String paramArray = jsonObject.getString("paramArray");
        SqlInjectionUtil.specialFilterContentForOnlineReport(dbKey, sql);
        boolean bl = dataSourceSafe = this.jmBaseConfig.getFirewall() != null ? this.jmBaseConfig.getFirewall().getDataSourceSafe() : false;
        if (dataSourceSafe && OkConvertUtils.isEmpty(dbKey)) {
            return Result.error(1001, "\u6570\u636e\u6e90\u4e0d\u5141\u8bb8\u4e3a\u7a7a\uff0c\u8bf7\u9009\u62e9\u6570\u636e\u6e90\uff01");
        }
        if (OkConvertUtils.isNotEmpty(dbKey) && (dbSource = this.jmReportDbSourceService.getByDbKey(dbKey)) == null) {
            return Result.error("\u6570\u636e\u6e90\u4e0d\u5b58\u5728");
        }
        Map<String, Object> map = null;
        try {
            map = this.reportDbService.loadTableData(dbKey, tableName, pageNo, pageSize, sql, paramArray);
        }
        catch (Exception e) {
            e.printStackTrace();
            return Result.error("SQL\u6267\u884c\u5931\u8d25\uff0c{}" + e.getMessage());
        }
        return Result.OK(map);
    }

    @PostMapping(value={"/queryFieldBySql"})
    public Result<?> b(@RequestBody JSONObject jsonObject, HttpServletRequest req) {
        boolean isDataSourceSafe;
        a.debug("============\u89e3\u6790sql==========");
        String sql = jsonObject.getString("sql");
        String dbKey = jsonObject.getString("dbSource");
        try {
            SqlInjectionUtil.specialFilterContentForOnlineReport(dbKey, sql);
        }
        catch (JimuReportException e) {
            a.error(e.getMessage(), (Throwable)e);
            return Result.error(e.getExceptionCode(), "SQL\u89e3\u6790\u5931\u8d25\uff1a" + e.getMessage());
        }
        Object paramArray = jsonObject.get((Object)"paramArray");
        String type = jsonObject.getString("type");
        boolean bl = isDataSourceSafe = this.jmBaseConfig.getFirewall() != null ? this.jmBaseConfig.getFirewall().getDataSourceSafe() : false;
        if (isDataSourceSafe && OkConvertUtils.isEmpty(dbKey)) {
            throw new JimuReportException("\u8bf7\u9009\u62e9\u6570\u636e\u6e90\uff0c\u4e0d\u5141\u8bb8\u4e3a\u7a7a\uff01");
        }
        Integer connectTimes = 0;
        JmreportDynamicDataSourceVo dbSource = null;
        if (OkConvertUtils.isNotEmpty(dbKey)) {
            dbSource = this.jmReportDbSourceService.getByDbKey(dbKey);
            connectTimes = dbSource.getConnectTimes();
            if (connectTimes != null && connectTimes > 5) {
                return Result.error("\u6570\u636e\u6e90\u914d\u7f6e\u4e0d\u6b63\u786e,\u8bf7\u4fee\u6539!");
            }
            if (dbSource == null) {
                return Result.error("\u6570\u636e\u6e90\u4e0d\u5b58\u5728");
            }
        }
        try {
            String[] roles = this.jimuTokenClient.getRoles(req);
            Map<String, Object> map = this.reportDbService.parseReportSql(sql, dbKey, paramArray, type, roles);
            if (map.get("message") != null) {
                return Result.OK(map);
            }
            Object fieldList = map.get("fieldList");
            if (OkConvertUtils.isEmpty(fieldList)) {
                return Result.error(1001, "\u6267\u884c\u6210\u529f\uff0c\u4f46\u662f\u6570\u636e\u4e3a\u7a7a\uff0c\u65e0\u6cd5\u89e3\u6790\u62a5\u8868\u5b57\u6bb5\uff01");
            }
            return Result.OK("\u89e3\u6790\u6210\u529f", map);
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            if (e instanceof JimuReportException) {
                JimuReportException e1 = (JimuReportException)e;
                return Result.error(e1.getExceptionCode(), e1.getMessage());
            }
            return Result.error(e.getMessage());
        }
    }

    @PostMapping(value={"/queryFieldByBean"})
    public Result<?> b(@RequestBody JSONObject jsonObject) {
        a.info("============\u89e3\u6790javabean==========");
        String javaType = jsonObject.getString("javaType");
        String javaValue = jsonObject.getString("javaValue");
        Boolean isPage = jsonObject.getBoolean("isPage");
        JSONObject paramJson = jsonObject.getJSONObject("param");
        Map<String, Object> param = i.b(paramJson);
        try {
            Object obj = i.c(javaType, javaValue);
            if (obj != null && obj instanceof IDataSetFactory) {
                IDataSetFactory factory = (IDataSetFactory)obj;
                List<Map<String, Object>> fieldList = i.a(factory, param, isPage);
                if (fieldList == null || fieldList.size() == 0) {
                    return Result.error("\u89e3\u6790\u6210\u529f\u4f46\u662f\u65e0\u6570\u636e!");
                }
                return Result.OK("\u89e3\u6790\u6210\u529f", fieldList);
            }
            return Result.error("javabean\u6570\u636e\u96c6\u9700\u8981\u5b9e\u73b0\u63a5\u53e3IDataSetFactory");
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            return Result.error(e.getMessage());
        }
    }

    @PostMapping(value={"/executeSelectApi"})
    public Result<?> a(HttpServletRequest request, @RequestParam(value="api") String api, @RequestParam(value="method") String method) {
        String token = request.getParameter("token");
        String apiConvert = request.getParameter("apiConvert");
        String paramArray = request.getParameter("paramArray");
        if (OkConvertUtils.isEmpty(token)) {
            token = this.jimuTokenClient.getToken();
        }
        a.info("\u62a5\u8868executeSelectApi:: api= " + api + ", method= " + method + ", token= " + token);
        Map<String, Object> map = this.reportDbService.executeSelectApi(api, method, token, apiConvert, paramArray);
        List<Map> paramList = this.reportDbService.parseData(map, api);
        return Result.OK(paramList);
    }

    @PostMapping(value={"/saveDb"})
    public Result<?> a(HttpServletRequest request, @RequestBody JmReportDb reportDb) {
        a.debug("============saveDb==========");
        try {
            if ("0".equals(reportDb.getDbType())) {
                boolean dataSourceSafe;
                SqlInjectionUtil.specialFilterContentForOnlineReport(reportDb.getDbSource(), reportDb.getDbDynSql());
                boolean bl = dataSourceSafe = this.jmBaseConfig.getFirewall() != null ? this.jmBaseConfig.getFirewall().getDataSourceSafe() : false;
                if (dataSourceSafe && OkConvertUtils.isEmpty(reportDb.getDbSource())) {
                    throw new JimuReportException("\u5b89\u5168\u6a21\u5f0f\u4e0b\uff0c\u4fdd\u5b58\u6570\u636e\u96c6 \u4e0d\u5141\u8bb8\u4f7f\u7528\u5e73\u53f0\u6570\u636e\u6e90\uff08\u8bf7\u914d\u7f6e\u6570\u636e\u6e90\uff09\uff01");
                }
            }
            String userName = this.jimuTokenClient.getUsername(request);
            reportDb.setCreateBy(userName);
            Date now = new Date();
            reportDb.setCreateTime(now);
            reportDb.setUpdateTime(now);
            reportDb = this.reportDbService.saveDb(reportDb);
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            return Result.error(e.getMessage());
        }
        return Result.OK(reportDb);
    }

    @GetMapping(value={"/field/tree/{reportId}"})
    public Result<?> b(HttpServletRequest request, @PathVariable(value="reportId") String reportId) {
        a.debug("============fieldTree==========");
        List<Object> fieldTreeList = new ArrayList();
        try {
            fieldTreeList = this.reportDbService.fieldTree(reportId);
        }
        catch (Exception e) {
            e.printStackTrace();
        }
        return Result.OK(fieldTreeList);
    }

    @GetMapping(value={"/queryIsPage/{reportId}"})
    public Result<?> c(HttpServletRequest request, @PathVariable(value="reportId") String reportId) {
        String dbCode = request.getParameter("dbcode");
        boolean bol = this.reportDbService.queryIsPage(reportId, dbCode);
        return Result.OK(bol);
    }

    @GetMapping(value={"/loadDbData/{dbId}"})
    public Result<?> b(HttpServletRequest request, @PathVariable(value="dbId") String dbId, @RequestParam(value="reportId", required=false) String reportId) {
        a.debug("============loadDbData==========");
        Map resultMap = this.reportDbService.loadDbData(dbId, reportId);
        return Result.OK(resultMap);
    }

    @GetMapping(value={"/initDataSource"})
    public Result<?> b(HttpServletRequest request) {
        a.debug("============initDataSource==========");
        String userName = "";
        String tenantId = "";
        if ("created".equals(this.jmBaseConfig.getSaasMode())) {
            userName = OkConvertUtils.getString(this.jimuTokenClient.getUsername(request), "\u83b7\u53d6\u4e0d\u5230\u7528\u6237\u8d26\u53f7");
        }
        if ("tenant".equals(this.jmBaseConfig.getSaasMode())) {
            tenantId = OkConvertUtils.getString(this.jimuTokenClient.getTenantId(), "\u83b7\u53d6\u4e0d\u5230\u79df\u6237ID");
        }
        List<JmReportDataSource> dataSouList = this.reportDbService.initDataSource(userName, tenantId);
        return Result.OK(dataSouList);
    }

    @GetMapping(value={"/delDbData/{dbId}"})
    public Result<?> d(HttpServletRequest request, @PathVariable(value="dbId") String dbId) {
        a.debug("============delDbData==========");
        this.reportDbService.delDbData(dbId);
        return Result.OK("");
    }

    @PostMapping(value={"/deleteParamByIds"})
    public Result<?> c(HttpServletRequest request, @RequestBody JSONObject deleParamsObj) {
        a.debug("============deleteParamByIds==========");
        JSONArray ids = deleParamsObj.getJSONArray("selectIds");
        String dbId = deleParamsObj.getString("id");
        String dbDynSql = deleParamsObj.getString("dbDynSql");
        this.jmReportDbParamService.deleteParamByIdsAndUpdateDbSql(ids, dbId, dbDynSql);
        return Result.OK();
    }

    @DeleteMapping(value={"/deleteFieldByIds"})
    public Result<?> e(HttpServletRequest request, @RequestBody String deleParamsObj) {
        a.debug("============deleParams==========");
        this.jmReportDbFieldService.deleteByIds(deleParamsObj);
        return Result.OK();
    }

    @DeleteMapping(value={"/delete"})
    @ResponseBody
    public Result<?> f(HttpServletRequest request, @RequestParam(name="id", required=true) String id) {
        JimuReport report = new JimuReport();
        report.setId(id);
        report.setDelFlag(1);
        this.jmReportDesignService.updateById(report);
        return Result.OK("\u5220\u9664\u6210\u529f!", true);
    }

    @GetMapping(value={"/reportCopy"})
    @ResponseBody
    public Result<?> g(HttpServletRequest request, @RequestParam(name="id", required=true) String id) {
        try {
            String userName = this.jimuTokenClient.getUsername(request);
            JimuReport report = new JimuReport();
            report.setCreateBy(userName);
            Date now = new Date();
            report.setCreateTime(now);
            report.setUpdateTime(now);
            report.setId(id);
            this.jmReportDesignService.reportCopy(report);
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            e.printStackTrace();
            return Result.error(403, "\u7cfb\u7edf\u64cd\u4f5c\u5931\u8d25");
        }
        return Result.OK("\u590d\u5236\u6210\u529f!", true);
    }

    @GetMapping(value={"/setTemplate"})
    @ResponseBody
    public Result<?> a(HttpServletRequest request, @RequestParam(name="id", required=true) String id, @RequestParam(name="template", required=true) Integer template) {
        JimuReport report = new JimuReport();
        report.setId(id);
        report.setTemplate(template);
        Integer i2 = this.jmReportDesignService.updateById(report);
        boolean tag = false;
        if (i2 > 0) {
            tag = true;
        }
        return Result.OK("\u8bbe\u7f6e\u6210\u529f!", tag);
    }

    @PostMapping(value={"/importExcel"})
    @ResponseBody
    public Result<Object> a(HttpServletRequest request, @RequestParam(value="file") MultipartFile file) throws IOException {
        Result<Object> r = new Result<Object>();
        Map<Integer, Map> map = this.jmReportDesignService.importExcel(file);
        if (map.size() > 0 && !map.isEmpty()) {
            r.setResult(map);
            r.setSuccess(true);
        } else {
            r.setSuccess(false);
        }
        return r;
    }

    /*
     * WARNING - Removed try catching itself - possible behaviour change.
     */
    @PostMapping(value={"/exportAllExcel"})
    @ResponseBody
    public Result<Object> a(HttpServletRequest request, HttpServletResponse response, @RequestBody JSONObject exportAllObj) throws IOException {
        HashMap mapReq = new HashMap(request.getParameterMap());
        a.info("===========exportAllExcel \u6267\u884c\u5bfc\u51faEXCEL action ==========");
        boolean bol = mapReq.containsKey("token");
        if (bol) {
            mapReq.remove("token");
        }
        String excelConfigId = exportAllObj.getString("excelConfigId");
        JSONObject queryParam = exportAllObj.getJSONObject("queryParam");
        long startTime = System.currentTimeMillis();
        JSONArray echartBase = exportAllObj.getJSONArray("base64Arry");
        Map<String, Object> map = this.exportExcel.exportExcel(excelConfigId, queryParam, (List)echartBase, null);
        File file = new File(map.get("name").toString());
        ServletOutputStream outputStream = response.getOutputStream();
        SXSSFWorkbook workbook = (SXSSFWorkbook)map.get("workbook");
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        HashMap<String, Object> mape = new HashMap<String, Object>(5);
        try {
            workbook.write((OutputStream)bos);
            String fileBase = Base64.encodeBase64String((byte[])bos.toByteArray());
            mape.put("file", fileBase);
            mape.put("success", true);
            mape.put("name", file.getName());
        }
        catch (IOException e) {
            e.printStackTrace();
            mape.put("error", e.getMessage());
        }
        finally {
            try {
                bos.close();
            }
            catch (IOException e) {
                e.printStackTrace();
            }
        }
        long endTime = System.currentTimeMillis();
        a.info("------\u5bfc\u51faexcel\u6570\u636e\u8fd0\u884c\u65f6\u95f4\uff1a" + (endTime - startTime) + "ms");
        return Result.OK(mape);
    }

    /*
     * WARNING - Removed try catching itself - possible behaviour change.
     */
    @PostMapping(value={"/exportAllExcelStream"})
    public void b(HttpServletRequest request, HttpServletResponse response, @RequestBody JSONObject exportAllObj) throws IOException {
        response.setCharacterEncoding("utf-8");
        response.setContentType("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
        response.addHeader("Content-Disposition", "attachment;filename=jmexport.xlsx");
        a.info("===========Begin exportAllExcelStream\uff0c \u5bfc\u51faEXCEL\u6570\u636e  ==========");
        HashMap mapReq = new HashMap(request.getParameterMap());
        boolean bol = mapReq.containsKey("token");
        if (bol) {
            mapReq.remove("token");
        }
        String excelConfigId = exportAllObj.getString("excelConfigId");
        JSONObject queryParam = exportAllObj.getJSONObject("queryParam");
        long startTime = System.currentTimeMillis();
        JSONArray echartBase = exportAllObj.getJSONArray("base64Arry");
        Object bigDataMode = queryParam.get((Object)"bigDataMode");
        a.info(" \u5927\u6570\u636e\u5bfc\u51fa\u72b6\u6001\uff1a {}", bigDataMode);
        ServletOutputStream outputStream = null;
        try {
            outputStream = response.getOutputStream();
            Map<String, Object> map = this.exportExcel.exportExcel(excelConfigId, queryParam, (List)echartBase, Boolean.parseBoolean(OkConvertUtils.getString(bigDataMode, "false")));
            SXSSFWorkbook workbook = (SXSSFWorkbook)map.get("workbook");
            workbook.write((OutputStream)outputStream);
            outputStream.flush();
            outputStream.close();
            workbook.dispose();
            workbook.close();
        }
        catch (Throwable e) {
            a.error(e.getMessage(), e);
            response.reset();
            response.setContentType("application/json; charset=utf-8");
            String msg = e.getMessage();
            if (e instanceof OutOfMemoryError || e instanceof StackOverflowError) {
                msg = "\u6570\u636e\u91cf\u8fc7\u5927\uff0c\u5185\u5b58\u6ea2\u51fa\u3002";
            }
            response.getWriter().write(JSONObject.toJSONString(Result.error(msg)));
        }
        finally {
            if (outputStream != null) {
                outputStream.flush();
                outputStream.close();
            }
            System.gc();
        }
        long endTime = System.currentTimeMillis();
        double minutes = (double)(endTime - startTime) / 60000.0;
        double seconds = (double)(endTime - startTime) / 1000.0;
        a.info("===========End exportAllExcelStream\uff0c\u5bfc\u51faEXCEL\u6570\u636e==========, \u603b\u8017\u65f6\uff1a" + new DecimalFormat("#.##").format(minutes) + "\u5206\uff08" + seconds + "s\uff09");
    }

    @RequestMapping(value={"/print"})
    public void a(HttpServletResponse response, HttpServletRequest request) throws Exception {
        HashMap content = new HashMap(5);
        this.a(request, response, content, "jmreport/desreport/print.ftl");
    }

    @PostMapping(value={"/putFile"})
    @ResponseBody
    public Result<JimuReport> h(HttpServletRequest request, @RequestParam(value="id") String id) {
        Result<JimuReport> result = new Result<JimuReport>();
        try {
            MultipartHttpServletRequest multipartRequest = (MultipartHttpServletRequest)request;
            MultipartFile multipartFile = multipartRequest.getFile("file");
            String url = "";
            String uploadType = this.jimuReportUploadConfig.getUploadType();
            url = "alioss".equals(uploadType) ? org.jeecg.modules.jmreport.common.util.a.b.a(multipartFile, "jimureport/images") : ("minio".equals(uploadType) ? org.jeecg.modules.jmreport.common.util.a.a.a(multipartFile, "jimureport/images") : this.jimuFileUploadHandler.a(multipartFile, "jimureport"));
            JimuReport design = new JimuReport();
            if (OkConvertUtils.isNotEmpty(url) && OkConvertUtils.isNotEmpty(id)) {
                design.setId(id);
                design.setThumb(url);
                this.jmReportDesignService.updateById(design);
                result.setMessage("\u5c01\u9762\u56fe\u4e0a\u4f20\u6210\u529f!");
                result.setResult(design);
            }
        }
        catch (Exception e) {
            result.setSuccess(false);
            result.setMessage("");
            a.error(e.getMessage(), (Throwable)e);
        }
        return result;
    }

    @JimuNoLoginRequired
    @GetMapping(value={"/download/image"})
    @ResponseBody
    public Result<Object> f(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String imageUrl = request.getParameter("imageUrl");
        Result<Object> result = new Result<Object>();
        if (OkConvertUtils.isEmpty(imageUrl)) {
            result.setSuccess(false);
            return result;
        }
        if (!imageUrl.contains("http")) {
            result.setSuccess(true);
            result.setResult(imageUrl);
        }
        String filePath = File.separator + "designreport" + File.separator + "images" + File.separator;
        String fileName = imageUrl.substring(imageUrl.lastIndexOf("/") + 1);
        if (imageUrl.contains("?")) {
            fileName = imageUrl.substring(imageUrl.lastIndexOf("/") + 1, imageUrl.lastIndexOf("?"));
        }
        String uploadpath = this.jimuReportUploadConfig.getPath().getUpload();
        imageUrl = imageUrl.replace("..", "");
        org.jeecg.modules.jmreport.desreport.util.c.a(fileName);
        File imageDir = new File(uploadpath + filePath);
        if (!imageDir.exists()) {
            imageDir.mkdirs();
        }
        a.info("----imageUrl------" + imageUrl);
        a.debug("----fileName------" + fileName);
        a.debug("----downFilePath------" + uploadpath + filePath + fileName);
        File imageFile = new File(uploadpath + filePath + fileName);
        if (!imageFile.exists()) {
            i.c(imageUrl);
            i.a(imageUrl, imageFile);
        }
        result.setSuccess(true);
        result.setResult(filePath + fileName);
        return result;
    }

    @PostMapping(value={"/addDataSource"})
    public Result<?> a(HttpServletRequest request, @RequestBody JmReportDataSource sysDataSource) {
        return this.reportDbService.addDataSource(sysDataSource, request);
    }

    @PostMapping(value={"/querySourceCode"})
    public Result<?> b(HttpServletRequest request, @RequestBody JmReportDataSource sysDataSource) {
        boolean bol = this.reportDbService.querySourceCode(sysDataSource);
        return Result.OK(bol);
    }

    @PostMapping(value={"/delDataSource"})
    public Result<?> c(HttpServletRequest request, @RequestBody JmReportDataSource sysDataSource) {
        this.reportDbService.delDataSource(sysDataSource);
        return Result.OK("\u5220\u9664\u6210\u529f", true);
    }

    /*
     * WARNING - Removed try catching itself - possible behaviour change.
     */
    @PostMapping(value={"/testConnection"})
    public Result a(@RequestBody JmreportDynamicDataSourceVo dbSource, HttpServletRequest req) {
        boolean dataSourceSafe = this.jmBaseConfig.getFirewall() != null ? this.jmBaseConfig.getFirewall().getDataSourceSafe() : false;
        String[] roles = this.jimuTokenClient.getRoles(req);
        boolean hasIntersection = e.a(roles, JmConst.ALLOW_DEV_SQL_ROLES);
        if (dataSourceSafe && !hasIntersection) {
            return Result.error("\u6570\u636e\u6e90\u5b89\u5168\u6a21\u5f0f\u4e0b\uff0c\u7981\u6b62\u4f7f\u7528\u6570\u636e\u6e90\u8fde\u63a5\u6d4b\u8bd5\uff01");
        }
        Connection conn = null;
        String key = dbSource.toString();
        a.info(" local cache key: " + key);
        this.jmReportDbSourceService.verifyConnectNumber();
        Object connetTimes = this.localCache.a(key);
        if (OkConvertUtils.isNotEmpty(connetTimes)) {
            int connetTime = OkConvertUtils.getInt(connetTimes);
            a.info(" local cache value: " + connetTime);
            if (connetTime >= 3) {
                return Result.error("\u6570\u636e\u6e90\u5df2\u8fde\u63a5\u9519\u8bef3\u6b21\u4ee5\u4e0a,\u8bf7\u68c0\u67e5\u914d\u7f6e\u4fe1\u606f\uff01");
            }
            if (connetTime == 0) {
                return Result.OK("\u6570\u636e\u5e93\u8fde\u63a5\u6210\u529f", true);
            }
        } else {
            this.localCache.a(key, 0, 3600000L);
        }
        try {
            String dbType = dbSource.getDbType();
            if (this.jmReportDbSourceService.isHave(JmConst.NO_SQL, dbType)) {
                boolean b2 = this.jmreportNoSqlService.testConnection(dbSource);
                if (b2) {
                    Result<Boolean> result = Result.OK("\u6570\u636e\u5e93\u8fde\u63a5\u6210\u529f", true);
                    return result;
                }
                this.localCache.a(key, 1);
                Result<Object> result = Result.error("\u6570\u636e\u5e93\u8fde\u63a5\u5931\u8d25,\u8bf7\u68c0\u67e5\u8fde\u63a5\u4fe1\u606f\u662f\u5426\u6b63\u786e.");
                return result;
            }
            Class.forName(dbSource.getDbDriver());
            DriverManager.setLoginTimeout(60);
            String dbUrl = org.jeecg.modules.jmreport.dyndb.util.b.h(dbSource.getDbUrl());
            conn = DriverManager.getConnection(dbUrl, dbSource.getDbUsername(), dbSource.getDbPassword());
            if (conn != null) {
                Driver driver = DriverManager.getDriver(dbUrl);
                String name = driver.getClass().getName();
                String mariadb = "org.mariadb.jdbc.Driver";
                String mysql7 = "com.mysql.cj.jdbc.Driver";
                String mysql5 = "com.mysql.jdbc.Driver";
                String mariadbName = "MARIADB";
                String mysqlName5 = "MYSQL5.5";
                String mysqlName7 = "MYSQL5.7";
                if (mariadb.equals(name) || mysql7.equals(name) || mysql5.equals(name)) {
                    if (mysqlName7.equals(dbSource.getDbType().toUpperCase()) && !mysql7.equals(dbSource.getDbDriver())) {
                        this.localCache.a(key, 1);
                        Result<Boolean> result = Result.OK("\u6570\u636e\u5e93\u8fde\u63a5\u6210\u529f,\u6570\u636e\u5e93\u9a71\u52a8\u53ef\u80fd\u4e0d\u6b63\u786e", false);
                        return result;
                    }
                    if (mysqlName5.equals(dbSource.getDbType().toUpperCase()) && !mysql5.equals(dbSource.getDbDriver())) {
                        this.localCache.a(key, 1);
                        Result<Boolean> result = Result.OK("\u6570\u636e\u5e93\u8fde\u63a5\u6210\u529f,\u6570\u636e\u5e93\u9a71\u52a8\u53ef\u80fd\u4e0d\u6b63\u786e", false);
                        return result;
                    }
                    if (mariadbName.equals(dbSource.getDbType().toUpperCase()) && !mariadb.equals(dbSource.getDbDriver())) {
                        this.localCache.a(key, 1);
                        Result<Boolean> result = Result.OK("\u6570\u636e\u5e93\u8fde\u63a5\u6210\u529f,\u6570\u636e\u5e93\u9a71\u52a8\u53ef\u80fd\u4e0d\u6b63\u786e", false);
                        return result;
                    }
                } else if (!name.equals(dbSource.getDbDriver())) {
                    this.localCache.a(key, 1);
                    Result<Boolean> result = Result.OK("\u6570\u636e\u5e93\u8fde\u63a5\u6210\u529f,\u6570\u636e\u5e93\u9a71\u52a8\u53ef\u80fd\u4e0d\u6b63\u786e", false);
                    return result;
                }
                Result<Boolean> result = Result.OK("\u6570\u636e\u5e93\u8fde\u63a5\u6210\u529f", true);
                return result;
            }
            this.localCache.a(key, 1);
            Result<Boolean> driver = Result.OK("\u6570\u636e\u5e93\u8fde\u63a5\u5931\u8d25\uff1a\u9519\u8bef\u672a\u77e5", true);
            return driver;
        }
        catch (ClassNotFoundException e2) {
            a.error(e2.toString(), (Throwable)e2);
            this.localCache.a(key, 1);
            Result<Object> result = Result.error("\u6570\u636e\u5e93\u8fde\u63a5\u5931\u8d25\uff1a\u9a71\u52a8\u7c7b\u4e0d\u5b58\u5728");
            return result;
        }
        catch (JimuReportException e3) {
            a.error(e3.toString(), (Throwable)e3);
            Result<Object> result = Result.error("\u6570\u636e\u5e93\u8fde\u63a5\u5931\u8d25\uff1a" + e3.getMessage());
            return result;
        }
        catch (Exception e4) {
            a.error(e4.toString(), (Throwable)e4);
            this.localCache.a(key, 1);
            Result<Object> result = Result.error("\u6570\u636e\u5e93\u8fde\u63a5\u5931\u8d25\uff1a" + e4.getMessage());
            return result;
        }
        finally {
            try {
                if (conn != null && !conn.isClosed()) {
                    conn.close();
                }
            }
            catch (SQLException e5) {
                a.error(e5.toString(), (Throwable)e5);
            }
        }
    }

    @PostMapping(value={"/qurestApi"})
    public Result<?> c(@RequestBody JSONObject jsonObject, HttpServletRequest request) {
        String apiSelectId = jsonObject.getString(b);
        jsonObject.remove((Object)b);
        JmReportDb jmReportDb = this.reportDbService.getById(apiSelectId);
        if (jmReportDb == null) {
            return Result.OK("", null);
        }
        String token = request.getParameter("token");
        if (OkConvertUtils.isEmpty(token)) {
            token = request.getHeader("token");
        }
        String apiUrl = jmReportDb.getApiUrl();
        Map<String, Object> systemParam = this.jimuTokenClient.getUserInfo(token);
        if (OkConvertUtils.isNotEmpty(apiUrl)) {
            apiUrl = i.a(apiUrl, systemParam, this.jmBaseConfig.getApiBasePath());
            apiUrl = i.j(apiUrl);
        }
        List<JmReportDbParam> list = this.jmReportDbParamService.list(jmReportDb.getId());
        if ("1".equals(jmReportDb.getDbType())) {
            a.debug("\u62a5\u8868API \u63a5\u53e3qurestApi(API\u89e3\u6790\u63a5\u53e3)");
            Map<String, JSONObject> dbParams = i.a(jmReportDb, jsonObject);
            JSONObject apiRequestParams = this.jmReportDesignService.getApiRequestParams(jmReportDb, dbParams, "true", "");
            Map apiData = this.jmReportDesignService.getApiData(jmReportDb, token, apiRequestParams);
            Object dataList = apiData.get("dataList");
            JSONObject resultObject = new JSONObject();
            resultObject.put("data", dataList);
            if (apiData.containsKey("linkList")) {
                resultObject.put("links", apiData.get("linkList"));
            }
            return Result.OK(resultObject);
        }
        if ("3".equals(jmReportDb.getDbType())) {
            JSONObject jso = JSONObject.parseObject((String)jmReportDb.getJsonData());
            return Result.OK(jso);
        }
        if ("2".equals(jmReportDb.getDbType())) {
            HashMap<String, Object> map = new HashMap<String, Object>(5);
            for (JmReportDbParam dbParam : list) {
                map.put(dbParam.getParamName(), dbParam.getParamValue());
            }
            JSONObject jso = JSONObject.parseObject((String)jmReportDb.getJsonData());
            IDataSetFactory factory = i.d(jmReportDb.getJavaType(), jmReportDb.getJavaValue());
            if ("1".equals(jmReportDb.getIsPage())) {
                JmPage page = factory.createPageData(map);
                return Result.OK(page.getRecords());
            }
            List<Map<String, Object>> javaBeanList = factory.createData(map);
            return Result.OK(javaBeanList);
        }
        return null;
    }

    @PostMapping(value={"/qurestSql"})
    public Result<?> d(@RequestBody JSONObject jsonObject, HttpServletRequest request) {
        String apiSelectId = jsonObject.getString(b);
        jsonObject.remove((Object)b);
        JmReportDb jmReportDb = this.reportDbService.getById(apiSelectId);
        List<Map<String, Object>> dataList = this.reportDbService.qurestechSql(jmReportDb, jsonObject);
        this.jmReportDesignService.replaceDbCode(jmReportDb, dataList);
        return Result.OK(i.b(dataList));
    }

    @GetMapping(value={"/dataCodeExist"})
    public Result<Boolean> a(@RequestParam(name="reportId", required=false) String reportId, @RequestParam(name="code") String code) {
        int count = this.reportDbService.getCount(reportId, code);
        return Result.OK(count > 0);
    }

    @PostMapping(value={"/getQueryInfo"})
    public Result<Map<String, Object>> a(@RequestBody Map<String, String> params, HttpServletRequest req) {
        String reportId = params.get("reportId");
        String param = params.get("param");
        List<QueryVO> ls = this.jmReportDesignService.getReportQueryInfo(reportId, param);
        HashMap<String, Object> res = new HashMap<String, Object>(5);
        res.put("list", ls);
        JimuReport rp = this.jmReportDesignService.getById(reportId);
        res.put("submitForm", rp.getSubmitForm());
        Map<String, Object> userInformation = i.getSystemParam();
        if (!CollectionUtils.isEmpty(userInformation)) {
            rp.setJsStr(i.b(rp.getJsStr(), userInformation));
        }
        res.put("jsStr", rp.getJsStr());
        res.put("cssStr", rp.getCssStr());
        res.put("rpName", rp.getName());
        res.put("jsonStr", rp.getJsonStrJson());
        return Result.OK(res);
    }

    @GetMapping(value={"/getQueryInfo"})
    @Deprecated
    public Result<Map<String, Object>> a(@RequestParam(name="reportId") String reportId, HttpServletRequest req, @RequestParam(value="param") String param) {
        List<QueryVO> ls = this.jmReportDesignService.getReportQueryInfo(reportId, param);
        HashMap<String, Object> res = new HashMap<String, Object>(5);
        res.put("list", ls);
        JimuReport rp = this.jmReportDesignService.getById(reportId);
        res.put("submitForm", rp.getSubmitForm());
        Map<String, Object> userInformation = i.getSystemParam();
        if (!CollectionUtils.isEmpty(userInformation)) {
            rp.setJsStr(i.b(rp.getJsStr(), userInformation));
        }
        res.put("jsStr", rp.getJsStr());
        res.put("cssStr", rp.getCssStr());
        res.put("rpName", rp.getName());
        res.put("jsonStr", rp.getJsonStrJson());
        return Result.OK(res);
    }

    @RequestMapping(value={"/addChart"})
    public Result<?> b(@RequestParam(name="chartType") String chartType, HttpServletRequest request) {
        JSONObject chartObj = this.jmReportDesignService.addChart(chartType);
        return Result.OK(chartObj);
    }

    @PostMapping(value={"/queryTableName"})
    public Result<?> a(HttpServletRequest request, @RequestParam(value="dbSource") String dbKey, @RequestParam(value="tableName") String tableName, @RequestParam(name="pageNo", defaultValue="1") Integer pageNo, @RequestParam(name="pageSize", defaultValue="50") Integer pageSize) {
        List<Map<String, Object>> tableList = this.reportDbService.queryTableName(dbKey, tableName);
        Map<String, Object> objectMap = n.a(tableList, pageNo, pageSize);
        return Result.OK(objectMap);
    }

    @PostMapping(value={"/queryTableFields"})
    public Result<?> c(HttpServletRequest request, @RequestParam(value="dbSource") String dbKey, @RequestParam(value="tableName") String tableName) {
        List<Map<String, Object>> fieldsList = this.reportDbService.loadDsTableFields(dbKey, tableName);
        return Result.OK(fieldsList);
    }

    @GetMapping(value={"/getReportByUser"})
    public Result<List<JimuReport>> i(HttpServletRequest req, @RequestParam(name="reportId") String reportId) {
        Result<List<JimuReport>> result = new Result<List<JimuReport>>();
        String username = "";
        if ("created".equals(this.jmBaseConfig.getSaasMode()) && OkConvertUtils.isNotEmpty(this.jimuTokenClient.getToken())) {
            username = OkConvertUtils.getString(this.jimuTokenClient.getUsername(req), "\u83b7\u53d6\u4e0d\u5230\u7528\u6237\u8d26\u53f7");
        }
        String tenantId = "";
        if ("tenant".equals(this.jmBaseConfig.getSaasMode()) && OkConvertUtils.isNotEmpty(this.jimuTokenClient.getToken())) {
            tenantId = OkConvertUtils.getString(this.jimuTokenClient.getTenantId(), "\u83b7\u53d6\u4e0d\u5230\u79df\u6237ID");
        }
        a.info("\u8fdb\u5165\u94bb\u53d6\u529f\u80fd\uff0cSaas\u6a21\u5f0f: " + this.jmBaseConfig.getSaasMode() + " ,\u767b\u5f55Token: " + this.jimuTokenClient.getToken());
        List<JimuReport> list = this.jmReportDesignService.getReportByUser(username, reportId, tenantId);
        result.setSuccess(true);
        result.setResult(list);
        return result;
    }

    @GetMapping(value={"/getReportChars"})
    public Result<List<JSONObject>> b(@RequestParam(name="reportId") String reportId, @RequestParam(name="charId", required=false) String charId) {
        JSONObject jsonObject;
        Object chartList;
        ArrayList<JSONObject> list = new ArrayList<JSONObject>();
        JimuReport report = this.jmReportDesignService.getById(reportId);
        if (report != null && null != (chartList = (jsonObject = report.getJsonStrJson()).get((Object)"chartList"))) {
            JSONArray jsonArray = JSONArray.parseArray((String)chartList.toString());
            for (int i2 = 0; i2 < jsonArray.size(); ++i2) {
                JSONObject charObject = new JSONObject();
                Object layerId = jsonArray.getJSONObject(i2).get((Object)"layer_id");
                Object config = jsonArray.getJSONObject(i2).get((Object)"config");
                JSONObject configObject = JSONObject.parseObject((String)config.toString());
                JSONObject titleObject = configObject.getJSONObject("title");
                Object text = titleObject.get((Object)"text");
                if (null == text || null == layerId) continue;
                if (OkConvertUtils.isNotEmpty(charId) && !charId.equals(layerId)) {
                    charObject.put("id", layerId);
                    charObject.put("name", text);
                    list.add(charObject);
                }
                if (!OkConvertUtils.isEmpty(charId)) continue;
                charObject.put("id", layerId);
                charObject.put("name", text);
                list.add(charObject);
            }
        }
        return Result.OK(list);
    }

    @PostMapping(value={"/getCharData"})
    public Result<JSONObject> e(@RequestBody JSONObject jsonObject, HttpServletRequest req) {
        String token = req.getParameter("X-Access-Token");
        String reportId = jsonObject.getString("reportId");
        String charId = jsonObject.getString("charId");
        String params = jsonObject.getString("params");
        JSONObject charData = this.jmReportDesignService.getCharData(reportId, charId, params, token);
        return Result.OK(charData);
    }

    @JimuNoLoginRequired
    @GetMapping(value={"/verificationToken"})
    public void c(HttpServletRequest request) {
        this.jimuTokenClient.verifyToken(request);
    }

    @PostMapping(value={"/exportPdfStream"})
    public void c(HttpServletRequest request, HttpServletResponse response, @RequestBody JSONObject exportAllObj) {
        HashMap mapReq = new HashMap(request.getParameterMap());
        a.info("===========exportPdfStream \u6267\u884c\u5bfc\u51faPDF action ==========");
        boolean bol = mapReq.containsKey("token");
        if (bol) {
            mapReq.remove("token");
        }
        String excelConfigId = exportAllObj.getString("excelConfigId");
        JSONObject queryParam = exportAllObj.getJSONObject("queryParam");
        Integer maxExportData = this.jmBaseConfig.getPageSizeNumber();
        if (OkConvertUtils.isEmpty(maxExportData)) {
            maxExportData = 10000;
        }
        queryParam.put("pageSize", (Object)maxExportData);
        queryParam.put("pageNo", (Object)1);
        Result<JimuReport> show = this.jmReportDesignService.show(excelConfigId, queryParam.toJSONString(), null);
        JimuReport result = show.getResult();
        Optional<Long> dataCountOpt = result.getDataList().values().stream().filter(obj -> obj instanceof ReportDbInfo).map(obj -> (ReportDbInfo)obj).filter(obj -> OkConvertUtils.isNotEmpty(obj) && OkConvertUtils.isNotEmpty(obj.getIsPage()) && obj.getIsPage().equals("1")).findFirst().map(ReportDbInfo::getCount);
        if (dataCountOpt.isPresent() && dataCountOpt.get() > (long)maxExportData.intValue()) {
            throw new JimuReportException("\u5bfc\u51faPDF\u5931\u8d25\uff0c\u6570\u636e\u8d85\u8fc71\u4e07\u6761\uff0c\u8bf7\u51cf\u5c11\u5bfc\u51fa\u6570\u636e\u91cf\uff01");
        }
        JSONObject jsonObject = this.jmReportFormService.fillInRender(show.getResult(), queryParam);
        result.setJsonStrJson(jsonObject);
        String dpiString = request.getParameter("dpi");
        float dpi = 96.0f;
        if (OkConvertUtils.isNotEmpty(dpiString)) {
            dpi = Float.parseFloat(dpiString);
        }
        JSONArray baseData = exportAllObj.getJSONArray("base64Arry");
        this.baseExportPdf.a(result, baseData, dpi, response, queryParam);
    }

    @GetMapping(value={"/getLinkageChartInfo"})
    public Result<Object> d(HttpServletRequest request) {
        String reportId = request.getParameter("reportId");
        String dbCode = request.getParameter("dbCode");
        String linkageDbCode = request.getParameter("linkageDbCode");
        List<JmReportDbParam> paramList = this.jmReportDbParamService.queryParamByDbcode(reportId, linkageDbCode);
        List<JmReportDbField> fieldList = this.jmReportDbFieldService.queryFieldsByDbcode(reportId, dbCode);
        HashMap<String, List<Object>> map = new HashMap<String, List<Object>>(5);
        map.put("paramList", paramList);
        map.put("fieldList", fieldList);
        return Result.OK(map);
    }

    @GetMapping(value={"/getListReportDb"})
    public Result<Map<String, Object>> c(@RequestParam(name="reportId") String reportId) {
        HashMap endMap = new HashMap(5);
        List<JmReportDb> list = this.reportDbService.getListReportDb(reportId);
        HashMap filedMap = new HashMap(5);
        HashMap<String, List<JmReportDbParam>> paramMap = new HashMap<String, List<JmReportDbParam>>(5);
        for (JmReportDb reportDb : list) {
            List<JmReportDbParam> paramList = this.jmReportDbParamService.list(reportDb.getId());
            paramMap.put(reportDb.getDbCode(), paramList);
        }
        endMap.put("reportDbParam", paramMap);
        return Result.OK(endMap);
    }

    @GetMapping(value={"/dictCodeSearch"})
    public Result<List<JmDictModel>> a(@RequestParam(name="key") String key, @RequestParam(name="text") String text, @RequestParam(name="reportId") String reportId, @RequestParam(name="paramSearch") String paramSearch, @RequestParam(name="params") String params, @RequestParam(name="pageNo", defaultValue="1") Integer pageNo) {
        Result<List<JmDictModel>> result = new Result<List<JmDictModel>>();
        List<JmReportDb> listReportDb = this.reportDbService.getListReportDb(reportId);
        String username = this.jimuTokenClient.getUsername();
        if (OkConvertUtils.isEmpty(key)) {
            return null;
        }
        String[] keys = key.split("__");
        for (JmReportDb reportDb : listReportDb) {
            if (keys.length != 2 || !keys[0].equals(reportDb.getDbCode())) continue;
            List<JmReportDbField> dbFields = this.jmReportDbFieldService.getByDbId(reportDb.getId());
            if ("false".equals(paramSearch)) {
                for (JmReportDbField dbField : dbFields) {
                    if (!dbField.getFieldName().equals(keys[1])) continue;
                    List<JmDictModel> jmDictModels = this.jmReportDesignService.queryQueryDictList(reportDb, dbField, text, params, pageNo);
                    result.setResult(jmDictModels);
                    result.setSuccess(true);
                    return result;
                }
                continue;
            }
            List<JmReportDbParam> paramList = this.jmReportDbParamService.list(reportDb.getId());
            for (JmReportDbParam dbParam : paramList) {
                if (!dbParam.getParamName().equals(keys[1])) continue;
                List<JmDictModel> jmDictModels = this.jmReportDictService.queryDictListByCode(dbParam.getDictCode(), keys[1], text, reportDb.getDbSource(), dbParam.getExtJson(), pageNo, false);
                result.setResult(jmDictModels);
                result.setSuccess(true);
                return result;
            }
        }
        return null;
    }

    @GetMapping(value={"/getDataSourceByPage"})
    public Result<?> a(HttpServletRequest request, @RequestParam(name="pageNo", defaultValue="1") Integer pageNo, @RequestParam(name="pageSize", defaultValue="10") Integer pageSize) {
        String userName = "";
        if ("created".equals(this.jmBaseConfig.getSaasMode()) && OkConvertUtils.isEmpty(userName = this.jimuTokenClient.getUsername(request))) {
            return Result.error("\u5f53\u524d\u65e0\u767b\u5f55\u7528\u6237");
        }
        JmPage<JmReportDataSource> dataSouList = this.reportDbService.getDataSourceByPages(userName, pageNo, pageSize);
        return Result.OK(dataSouList);
    }

    @GetMapping(value={"/getDataSourceById"})
    public Result<?> j(HttpServletRequest request, @RequestParam(name="id") String id) {
        String tenantId;
        JmReportDataSource source = this.jmReportDbSourceService.selectById(id);
        if ("created".equals(this.jmBaseConfig.getSaasMode())) {
            String userName = OkConvertUtils.getString(this.jimuTokenClient.getUsername(request), "\u83b7\u53d6\u4e0d\u5230\u7528\u6237\u8d26\u53f7");
            if (!userName.equals(source.getCreateBy())) {
                return Result.error("\u5f00\u542f\u4e86Saas\u6a21\u5f0f\uff1a\u7528\u6237\u53ea\u80fd\u770b\u81ea\u5df1\u7684\u6570\u636e\uff01");
            }
        } else if ("tenant".equals(this.jmBaseConfig.getSaasMode()) && !(tenantId = OkConvertUtils.getString(this.jimuTokenClient.getTenantId(), "\u83b7\u53d6\u4e0d\u5230\u79df\u6237ID")).equals(source.getTenantId())) {
            return Result.error("\u5f00\u542f\u4e86Saas\u6a21\u5f0f\uff1a\u7528\u6237\u53ea\u80fd\u770b\u6240\u5c5e\u79df\u6237\u7684\u6570\u636e\uff01");
        }
        if (OkConvertUtils.isNotEmpty(source)) {
            String dbPass = source.getDbPassword();
            if (dbPass.startsWith("@JmAES")) {
                source.setDbPassword(g.f(dbPass));
            } else if (dbPass.startsWith("@JimuReport")) {
                source.setDbPassword(f.d(source.getDbPassword().replace("@JimuReport", "")));
            }
        }
        return Result.OK(source);
    }

    @GetMapping(value={"/exportReportConfig"})
    @ResponseBody
    public Result<Object> d(@RequestParam(name="id") String id) {
        HashMap<String, Object> map = new HashMap<String, Object>(5);
        try {
            String configJsonString = this.jmReportDesignService.getExportReportConfigJsonString(id);
            byte[] arr = configJsonString.getBytes("utf-8");
            String fileBase = Base64.encodeBase64String((byte[])arr);
            map.put("file", fileBase);
            map.put("success", true);
        }
        catch (Exception e2) {
            a.error("\u5bfc\u51fa\u6587\u4ef6\u6587\u4ef6\u51fa\u9519\uff0ce:{}", (Throwable)e2);
            map.put("error", e2.getMessage());
        }
        return Result.OK(map);
    }

    @RequestMapping(value={"/importReportConfig"}, method={RequestMethod.POST})
    public Result<Object> a(@RequestParam(value="file") MultipartFile file, HttpServletRequest request) {
        try {
            String type = request.getParameter("type");
            this.jmReportDesignService.importReportJson(file, type);
            return Result.OK("\u5bfc\u5165\u6210\u529f\uff01");
        }
        catch (JimuReportException e2) {
            a.error("\u5bfc\u5165\u6587\u4ef6\u6587\u4ef6\u51fa\u9519\uff0ce:{}", (Throwable)e2);
            return Result.error(e2.getMessage());
        }
        catch (Exception e3) {
            a.error("\u5bfc\u5165\u6587\u4ef6\u6587\u4ef6\u51fa\u9519\uff0ce:{}", (Throwable)e3);
            return Result.error("\u5bfc\u5165\u5931\u8d25\uff01");
        }
    }

    @GetMapping(value={"/generateTemplateByDesign"})
    public void a(@RequestParam(value="desformId", required=false) String desformId, @RequestParam(value="desformCode", required=false) String desformCode, @RequestParam(value="regeneration") Boolean regeneration, HttpServletRequest request, HttpServletResponse response) throws Exception {
        String getDeformByIdUrl;
        String getDeformIdUrl;
        String baseUrl = f.getBaseUrl();
        if (baseUrl.endsWith("/")) {
            baseUrl = baseUrl.substring(0, baseUrl.lastIndexOf("/"));
        }
        HashMap<String, String> paramMap = new HashMap<String, String>();
        paramMap.put("X-Access-Token", this.jimuTokenClient.getToken(request));
        if (OkConvertUtils.isNotEmpty(desformId)) {
            getDeformIdUrl = baseUrl + "/desform/queryByIdOrCode?id=" + desformId;
            getDeformByIdUrl = baseUrl + "/desform/api/v2/data/${desformId}/queryById?id=${id}&token=${token}".replace("${desformId}", desformId);
        } else {
            getDeformIdUrl = baseUrl + "/desform/queryByIdOrCode?desformCode=" + desformCode;
            getDeformByIdUrl = baseUrl + "/desform/api/data/${desformCode}/queryById?id=${id}&token=${token}".replace("${desformCode}", desformCode);
        }
        ResponseEntity<String> idAndCodeEntity = r.a(getDeformIdUrl, paramMap, String.class, new Object[0]);
        String idCode = (String)idAndCodeEntity.getBody();
        JSONObject idCodeJson = JSONObject.parseObject((String)idCode, (Feature[])new Feature[]{Feature.OrderedField});
        Boolean success = idCodeJson.getBoolean("success");
        if (!success.booleanValue()) {
            throw new JimuReportException("\u751f\u6210\u6a21\u677f\u5931\u8d25");
        }
        desformCode = idCodeJson.getJSONObject("result").getString("desformCode");
        desformId = idCodeJson.getJSONObject("result").getString("id");
        String getFiledsUrl = baseUrl + "/desform/api/fields/" + desformCode + "?subTable=true";
        ResponseEntity<String> responseEntity = r.a(getFiledsUrl, paramMap, String.class, new Object[0]);
        String body = (String)responseEntity.getBody();
        Map<String, Object> map = this.desGenerateService.generateTemplateByDesign(getDeformByIdUrl, desformId, desformCode, body, baseUrl, regeneration);
        String reportId = String.valueOf(map.get("excelConfigId"));
        response.sendRedirect(baseUrl + "/jmreport/index/" + reportId + "?token=" + this.jimuTokenClient.getToken(request) + "&tenantId=" + this.jimuTokenClient.getTenantId());
    }

    @DeleteMapping(value={"/deleteReportById"})
    public Result<?> k(HttpServletRequest request, @RequestParam(name="id") String id) {
        this.saasModeSecurityUtil.rejectAccessSaasData(request, id);
        this.jmReportDesignService.deleteById(id);
        return Result.OK("\u5220\u9664\u6210\u529f!", true);
    }

    @PostMapping(value={"/revertReportById"})
    public Result<?> b(HttpServletRequest request, @RequestBody JmReportDb jmReportDb) {
        this.saasModeSecurityUtil.rejectAccessSaasData(request, jmReportDb.getId());
        JimuReport report = new JimuReport();
        report.setId(jmReportDb.getId());
        report.setDelFlag(org.jeecg.modules.jmreport.common.constant.a.b);
        this.jmReportDesignService.updateById(report);
        return Result.OK("\u8fd8\u539f\u6210\u529f!", true);
    }

    @PostMapping(value={"/generateTestData"})
    public Result<List<Map<String, Object>>> e(@RequestBody String fieldJson) {
        List<Map<String, Object>> maps = this.jmReportDesignService.generateTestData(fieldJson);
        return Result.OK(maps);
    }

    @RequiresRoles(value={"admin", "lowdeveloper", "dbadeveloper"}, logical=Logical.OR)
    @DeleteMapping(value={"/clearRecycleBin"})
    public Result<String> e(HttpServletRequest request) {
        this.jmReportDesignService.clearRecycleBin(request);
        return Result.OK("\u6e05\u7a7a\u56de\u6536\u7ad9\u6210\u529f\uff01");
    }

    @GetMapping(value={"/getDataSourceType"})
    public Result<String> f(@RequestParam(value="dbKey", required=false) String dbKey) {
        JmReportDataSource dataSource;
        String dbName = OkConvertUtils.isNotEmpty(dbKey) ? (null != (dataSource = this.jmReportDbSourceService.getById(dbKey)) && OkConvertUtils.isNotEmpty(dataSource.getDbType()) ? dataSource.getDbType() : "mysql") : e.getDatabaseType();
        return Result.OK(dbName.toLowerCase());
    }

    @PostMapping(value={"/updateNameById"})
    public Result<String> a(@RequestBody JimuReport report) {
        this.jmReportDesignService.updateNameById(report);
        return Result.OK("");
    }

    @GetMapping(value={"/query/multiple/initValue"})
    public Result<List<JmDictModel>> a(@RequestParam(name="key") String key, @RequestParam(name="reportId") String reportId, @RequestParam(name="paramSearch") String paramSearch, @RequestParam(name="intValue") String intValue) {
        if (OkConvertUtils.isEmpty(intValue)) {
            return null;
        }
        Result<List<JmDictModel>> result = new Result<List<JmDictModel>>();
        List<JmReportDb> listReportDb = this.reportDbService.getListReportDb(reportId);
        if (OkConvertUtils.isEmpty(key)) {
            return null;
        }
        String[] keys = key.split("__");
        for (JmReportDb reportDb : listReportDb) {
            if (keys.length != 2 || !keys[0].equals(reportDb.getDbCode())) continue;
            List<JmReportDbField> dbFields = this.jmReportDbFieldService.getByDbId(reportDb.getId());
            if ("false".equals(paramSearch)) {
                for (JmReportDbField dbField : dbFields) {
                    if (!dbField.getFieldName().equals(keys[1])) continue;
                    List<JmDictModel> jmDictModels = this.jmReportDictService.queryDictListByInitValue(dbField.getDictCode(), dbField.getFieldName(), intValue, reportDb.getDbSource());
                    result.setResult(jmDictModels);
                    result.setSuccess(true);
                    return result;
                }
                continue;
            }
            List<JmReportDbParam> paramList = this.jmReportDbParamService.list(reportDb.getId());
            for (JmReportDbParam dbParam : paramList) {
                if (!dbParam.getParamName().equals(keys[1])) continue;
                List<JmDictModel> jmDictModels = this.jmReportDictService.queryDictListByInitValue(dbParam.getDictCode(), dbParam.getParamName(), intValue, reportDb.getDbSource());
                result.setResult(jmDictModels);
                result.setSuccess(true);
                return result;
            }
        }
        return null;
    }

    @GetMapping(value={"/exportReport"})
    public void a(HttpServletRequest request, HttpServletResponse response, @RequestParam(name="exportParams") String exportParams, @RequestParam(name="zipName", required=false) String zipName) {
        this.jimuTokenClient.verifyToken(request);
        this.jmReportExportService.exportReport(response, request, exportParams, zipName);
    }

    @PostMapping(value={"/export/word"})
    public void d(HttpServletRequest request, HttpServletResponse response, @RequestBody JSONObject exportAllObj) {
        HashMap mapReq = new HashMap(request.getParameterMap());
        boolean bol = mapReq.containsKey("token");
        if (bol) {
            mapReq.remove("token");
        }
        String excelConfigId = exportAllObj.getString("excelConfigId");
        JSONObject queryParam = exportAllObj.getJSONObject("queryParam");
        Integer maxExportData = this.jmBaseConfig.getPageSizeNumber();
        if (OkConvertUtils.isEmpty(maxExportData)) {
            maxExportData = 10000;
        }
        queryParam.put("pageSize", (Object)maxExportData);
        queryParam.put("pageNo", (Object)1);
        Result<JimuReport> show = this.jmReportDesignService.show(excelConfigId, queryParam.toJSONString(), null);
        JimuReport result = show.getResult();
        Optional<Long> dataCountOpt = result.getDataList().values().stream().filter(obj -> obj instanceof ReportDbInfo).map(obj -> (ReportDbInfo)obj).filter(obj -> OkConvertUtils.isNotEmpty(obj) && OkConvertUtils.isNotEmpty(obj.getIsPage()) && obj.getIsPage().equals("1")).findFirst().map(ReportDbInfo::getCount);
        if (dataCountOpt.isPresent() && dataCountOpt.get() > (long)maxExportData.intValue()) {
            throw new JimuReportException("\u5bfc\u51faword\u5931\u8d25\uff0c\u6570\u636e\u8d85\u8fc71\u4e07\u6761\uff0c\u8bf7\u51cf\u5c11\u5bfc\u51fa\u6570\u636e\u91cf\uff01");
        }
        JSONObject jsonObject = this.jmReportFormService.fillInRender(show.getResult(), queryParam);
        result.setJsonStrJson(jsonObject);
        String dpiString = request.getParameter("dpi");
        int dpi = 96;
        if (OkConvertUtils.isNotEmpty(dpiString)) {
            dpi = Integer.parseInt(dpiString);
        }
        JSONArray layerData = exportAllObj.getJSONArray("base64Arry");
        try {
            org.jeecg.modules.jmreport.b.a.b.a exportHandler = new org.jeecg.modules.jmreport.b.a.b.a(result, dpi, layerData, queryParam);
            exportHandler.a(response, result.getName());
        }
        catch (IOException e2) {
            response.setStatus(500);
            a.error(e2.getMessage(), (Throwable)e2);
        }
    }
}
