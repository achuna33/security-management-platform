/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  com.alibaba.fastjson.JSONArray
 *  com.alibaba.fastjson.JSONObject
 *  lombok.Generated
 *  org.apache.commons.io.FilenameUtils
 *  org.apache.commons.lang3.StringUtils
 *  org.jeecgframework.minidao.util.SnowflakeIdWorker
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.beans.factory.annotation.Autowired
 *  org.springframework.core.env.Environment
 *  org.springframework.http.ResponseEntity
 *  org.springframework.http.client.ClientHttpRequestFactory
 *  org.springframework.http.client.HttpComponentsClientHttpRequestFactory
 *  org.springframework.http.converter.FormHttpMessageConverter
 *  org.springframework.http.converter.StringHttpMessageConverter
 *  org.springframework.scheduling.annotation.Scheduled
 *  org.springframework.stereotype.Component
 *  org.springframework.web.client.RestClientException
 *  org.springframework.web.client.RestTemplate
 *  org.springframework.web.multipart.MultipartFile
 */
package org.jeecg.modules.jmreport.automate.a;

import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import lombok.Generated;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.lang3.StringUtils;
import org.jeecg.modules.jmreport.automate.c.b;
import org.jeecg.modules.jmreport.automate.model.JimuReportAutoExportVO;
import org.jeecg.modules.jmreport.common.expetion.JimuReportException;
import org.jeecg.modules.jmreport.common.util.DateUtils;
import org.jeecg.modules.jmreport.common.util.JimuSpringContextUtils;
import org.jeecg.modules.jmreport.common.util.OkConvertUtils;
import org.jeecg.modules.jmreport.common.util.c;
import org.jeecg.modules.jmreport.common.util.g;
import org.jeecg.modules.jmreport.common.util.i;
import org.jeecg.modules.jmreport.common.util.k;
import org.jeecg.modules.jmreport.common.vo.Result;
import org.jeecg.modules.jmreport.config.oss.JmReportUploadConfig;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportExportLogDao;
import org.jeecg.modules.jmreport.desreport.entity.JimuReportExportLog;
import org.jeecg.modules.jmreport.desreport.express.ExpressUtil;
import org.jeecg.modules.jmreport.desreport.service.IJmReportExportService;
import org.jeecgframework.minidao.util.SnowflakeIdWorker;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.env.Environment;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.http.converter.StringHttpMessageConverter;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.multipart.MultipartFile;

@Component(value="autoAsyncTasks")
public class a {
    @Generated
    private static final Logger b = LoggerFactory.getLogger(a.class);
    private static final String c = File.separator + "temp" + File.separator + "jimuAuto" + File.separator + "export" + File.separator;
    private static final String d = "auto_export.py";
    private static final Map<String, RestTemplate> e = new ConcurrentHashMap<String, RestTemplate>(4);
    private static final String f = "/export/report";
    private static final ScheduledExecutorService g = Executors.newScheduledThreadPool(10);
    public static ExecutorService a = Executors.newFixedThreadPool(10);
    @Autowired
    org.jeecg.modules.jmreport.automate.conf.a automateConfigBean;
    @Autowired
    org.jeecg.modules.jmreport.automate.c.a mailHandler;
    @Autowired
    b pyExecHandler;
    @Autowired
    JimuReportExportLogDao jimuReportExportLogDao;
    @Autowired
    private JmReportUploadConfig jimuReportUploadConfig;
    @Autowired
    IJmReportExportService jmReportExportService;

    @Deprecated
    public void a(JimuReportAutoExportVO jimuReportAutoExportVO, boolean useScript) {
        String exportType = jimuReportAutoExportVO.getExportType();
        if (OkConvertUtils.isEmpty(exportType)) {
            exportType = "PDF";
        }
        StringBuilder reports = new StringBuilder();
        if (OkConvertUtils.isNotEmpty(jimuReportAutoExportVO.getReportParams())) {
            Iterator<JimuReportAutoExportVO.a> iterator = jimuReportAutoExportVO.getReportParams().iterator();
            while (iterator.hasNext()) {
                String paramsReq;
                JimuReportAutoExportVO.a reportDetail = iterator.next();
                Object report2 = reportDetail.getId();
                Map<String, String> params = reportDetail.getParams();
                if (null != params && !params.isEmpty() && StringUtils.isNotEmpty((CharSequence)(paramsReq = this.a(params)))) {
                    report2 = (String)report2 + "?" + paramsReq;
                }
                report2 = this.a((String)report2, jimuReportAutoExportVO);
                reports.append((String)report2).append(iterator.hasNext() ? "#J#" : "");
            }
        } else {
            List<String> reportIds = jimuReportAutoExportVO.getReportIds();
            reports = new StringBuilder(reportIds.stream().map(report -> this.a((String)report, jimuReportAutoExportVO)).collect(Collectors.joining("#J#")));
        }
        String batchNo = jimuReportAutoExportVO.getBatchNo();
        String jmViewUrl = this.b(jimuReportAutoExportVO);
        String downloadPath = this.getAtoExportDownloadPath();
        String logId = this.a(useScript ? "script" : "plugin", batchNo, exportType, downloadPath + File.separator + batchNo + File.separator, reports.toString(), jimuReportAutoExportVO.getExportFrom(), jimuReportAutoExportVO.getFromId(), "doing", "");
        jimuReportAutoExportVO.setExportLogId(logId);
        g.schedule(() -> this.a(batchNo, false, "\u5bfc\u51fa\u8d85\u65f6"), (long)this.automateConfigBean.getExport().getTimeout(), TimeUnit.MINUTES);
        StringBuilder finalReports = reports;
        String finalExportType = exportType;
        a.execute(() -> {
            Result<?> result;
            HashMap<String, Object> params = new HashMap<String, Object>();
            params.put("batch_no", batchNo);
            params.put("export_type", jimuReportAutoExportVO.getExportType());
            params.put("report_ids", jimuReportAutoExportVO.getReportIds());
            params.put("report_params", jimuReportAutoExportVO.getReportParams4Py());
            params.put("jimu_view_url", jmViewUrl);
            params.put("base_download_path", downloadPath);
            params.put("token", jimuReportAutoExportVO.getToken());
            if (useScript) {
                String scriptPath = this.pyExecHandler.a(d);
                String jsonPyParam = JSONObject.toJSONString(params);
                jsonPyParam = org.jeecg.modules.jmreport.common.util.g.a(jsonPyParam.getBytes(StandardCharsets.UTF_8));
                ArrayList<String> args = new ArrayList<String>(Collections.singletonList(jsonPyParam));
                result = this.pyExecHandler.a(scriptPath, args.toArray(new String[0]));
            } else {
                RestTemplate pluginClient = this.getPluginClient();
                params.put("print_report", false);
                try {
                    String pluginDomain = this.automateConfigBean.getExport().getPluginDomain();
                    ResponseEntity res = pluginClient.postForEntity(pluginDomain + f, params, Result.class, new Object[0]);
                    result = (Result<?>)res.getBody();
                }
                catch (RestClientException e) {
                    result = Result.error(e.getMessage());
                }
            }
            boolean isSuccess = null != result && result.isSuccess();
            this.a(batchNo, isSuccess, null != result ? result.getMessage() : "");
            if (isSuccess) {
                String uploadedUrl = null;
                try {
                    uploadedUrl = this.c(jimuReportAutoExportVO.getFileSyncPath(), null);
                }
                catch (Exception exception) {
                    // empty catch block
                }
                if (OkConvertUtils.isNotEmpty(uploadedUrl)) {
                    jimuReportAutoExportVO.setFileSyncedPath(uploadedUrl);
                }
                this.c(jimuReportAutoExportVO);
            } else {
                this.a(jimuReportAutoExportVO, null != result ? result.getMessage() : "");
            }
        });
    }

    public Result<?> a(JimuReportAutoExportVO jimuReportAutoExportVO) {
        Result<Object> result;
        if (OkConvertUtils.isEmpty(jimuReportAutoExportVO)) {
            return Result.error("\u53c2\u6570\u5f02\u5e38");
        }
        org.jeecg.modules.jmreport.common.util.c.b("\u53c2\u6570\u5f02\u5e38", jimuReportAutoExportVO);
        List<JimuReportAutoExportVO.a> reportParams = jimuReportAutoExportVO.getReportParams();
        if (OkConvertUtils.isEmpty(reportParams)) {
            return Result.error("\u8bf7\u9009\u62e9\u9700\u8981\u5bfc\u51fa\u7684\u62a5\u8868");
        }
        String batchNo = DateUtils.b(new Date(), "yyyyMMddHHmmss") + k.getInstance().a(6);
        jimuReportAutoExportVO.setBatchNo(batchNo);
        JSONArray exportParams = jimuReportAutoExportVO.getReportParams4ExportMore();
        String downloadPath = this.getAtoExportDownloadPath() + File.separator + batchNo + File.separator;
        String zipFilePath = null;
        try {
            this.jmReportExportService.exportMore(exportParams, null, null, downloadPath);
            zipFilePath = this.b(batchNo, downloadPath);
            try {
                String uploadedUrl = this.c(jimuReportAutoExportVO.getFileSyncPath(), zipFilePath);
                if (OkConvertUtils.isNotEmpty(uploadedUrl)) {
                    jimuReportAutoExportVO.setFileSyncedPath(uploadedUrl);
                }
            }
            catch (Exception uploadedUrl) {
                // empty catch block
            }
            result = Result.OK("\u5bfc\u51fa\u62a5\u8868\u6210\u529f", batchNo);
        }
        catch (Exception e) {
            b.error("\u5bfc\u51fa\u62a5\u8868\u5931\u8d25:{}", (Object)e.getMessage(), (Object)e);
            result = Result.error("\u5bfc\u51fa\u62a5\u8868\u5931\u8d25: " + e.getMessage());
        }
        try {
            String logId = this.a("java", batchNo, "", zipFilePath, exportParams.toJSONString(), jimuReportAutoExportVO.getExportFrom(), jimuReportAutoExportVO.getFromId(), result.isSuccess() ? "success" : "failed", result.isSuccess() ? "" : result.getMessage());
            jimuReportAutoExportVO.setExportLogId(logId);
            if (OkConvertUtils.isNotEmpty(jimuReportAutoExportVO.getReceiverEmail())) {
                if (result.isSuccess()) {
                    this.c(jimuReportAutoExportVO);
                } else {
                    this.a(jimuReportAutoExportVO, result.getMessage());
                }
            }
        }
        catch (Exception e) {
            b.error("\u6dfb\u52a0\u5bfc\u51fa\u8bb0\u5f55\u5e76\u53d1\u9001\u901a\u77e5\u5931\u8d25:{}", (Object)e.getMessage(), (Object)e);
        }
        return result;
    }

    private String b(String batchNo, String downloadPath) {
        File downloadPathF = new File(downloadPath);
        if (!downloadPathF.exists()) {
            b.error("\u6253\u5305\u5bfc\u51fa\u6587\u4ef6\u5931\u8d25:\u4e0b\u8f7d\u76ee\u5f55\u4e0d\u5b58\u5728");
            return null;
        }
        String zipFileName = batchNo + ".zip";
        String zipFilePath = downloadPathF.getParent() + File.separator + zipFileName;
        try {
            i.a(zipFilePath, downloadPath);
        }
        catch (Exception e) {
            throw new JimuReportException("\u6253\u5305\u5bfc\u51fa\u6587\u4ef6\u5931\u8d25: " + e.getMessage(), e);
        }
        try {
            i.a(downloadPathF);
        }
        catch (Exception e) {
            b.error("\u5220\u9664\u539f\u59cb\u5bfc\u51fa\u6587\u4ef6\u5931\u8d25:{}", (Object)e.getMessage(), (Object)e);
        }
        return zipFilePath;
    }

    private String c(String relativePath, String exportedFilePath) {
        if (OkConvertUtils.isEmpty(relativePath)) {
            b.warn("\u53d6\u6d88\u4e0a\u4f20\u5bfc\u51fa\u6587\u4ef6:\u672a\u5f00\u542f\u4e0a\u4f20");
            return null;
        }
        File zipFile = new File(exportedFilePath);
        if (!zipFile.exists()) {
            b.warn("\u4e0a\u4f20\u5bfc\u51fa\u6587\u4ef6\u5931\u8d25:\u538b\u7f29\u6587\u4ef6\u4e0d\u5b58\u5728");
            return null;
        }
        try {
            String uploadType = this.jimuReportUploadConfig.getUploadType();
            String url = "";
            if ("alioss".equals(uploadType)) {
                b.debug("\u8fdb\u5165OSS\u65b9\u6cd5----->CommonConstant.UPLOAD_TYPE_OSS  alioss");
                url = org.jeecg.modules.jmreport.common.util.a.b.a(new a(zipFile, zipFile.getName(), null), relativePath);
            } else if ("minio".equals(uploadType)) {
                b.debug("\u8fdb\u5165MINIO\u65b9\u6cd5----->CommonConstant.UPLOAD_TYPE_MINIO  minio");
                url = org.jeecg.modules.jmreport.common.util.a.a.a(new a(zipFile, zipFile.getName(), null), relativePath);
            } else {
                b.warn("\u53d6\u6d88\u4e0a\u4f20\u5bfc\u51fa\u6587\u4ef6:uploadType\u662f\u672c\u5730\u65f6\u4e0d\u4e0a\u4f20\u5bfc\u51fa\u7684\u6587\u4ef6");
                return null;
            }
            return url;
        }
        catch (Exception e) {
            b.warn("\u4e0a\u4f20\u5bfc\u51fa\u6587\u4ef6\u5931\u8d25:{}", (Object)e.getMessage(), (Object)e);
            return null;
        }
    }

    @Deprecated
    private void a(String batchNo, boolean isSuccess, String msg) {
        try {
            JimuReportExportLog jimuReportExportLog = new JimuReportExportLog();
            jimuReportExportLog.setBatchNo(batchNo);
            jimuReportExportLog.setStatus(isSuccess ? "success" : "failed");
            if (!isSuccess) {
                jimuReportExportLog.setErrMsg(msg);
            }
            jimuReportExportLog.setUpdateTime(new Date());
            this.jimuReportExportLogDao.updateStatus(jimuReportExportLog);
        }
        catch (Throwable e) {
            b.error(e.getMessage(), e);
        }
    }

    private String a(String channel, String batchNo, String exportType, String downloadPath, String reports, String exportFrom, String fromId, String status, String errorMsg) {
        JimuReportExportLog jimuReportExportLog = new JimuReportExportLog();
        jimuReportExportLog.setId(SnowflakeIdWorker.generateId().toString());
        jimuReportExportLog.setBatchNo(batchNo);
        jimuReportExportLog.setExportType(exportType);
        jimuReportExportLog.setExportFrom(exportFrom);
        jimuReportExportLog.setFromId(fromId);
        jimuReportExportLog.setExportChannel(channel);
        jimuReportExportLog.setDownloadPath(downloadPath);
        jimuReportExportLog.setCreateTime(new Date());
        jimuReportExportLog.setReportId(reports);
        jimuReportExportLog.setStatus(status);
        jimuReportExportLog.setErrMsg(errorMsg);
        this.jimuReportExportLogDao.insert(jimuReportExportLog);
        return jimuReportExportLog.getId();
    }

    @Deprecated
    private RestTemplate getPluginClient() {
        String key = this.automateConfigBean.getExport().getPluginDomain();
        if (!e.containsKey(key)) {
            HttpComponentsClientHttpRequestFactory requestFactory = new HttpComponentsClientHttpRequestFactory();
            requestFactory.setConnectTimeout(60000);
            requestFactory.setReadTimeout(600000);
            RestTemplate restTemplate = new RestTemplate((ClientHttpRequestFactory)requestFactory);
            FormHttpMessageConverter fastConverter = new FormHttpMessageConverter();
            restTemplate.getMessageConverters().add(fastConverter);
            restTemplate.getMessageConverters().set(1, new StringHttpMessageConverter(StandardCharsets.UTF_8));
            e.put(key, restTemplate);
        }
        return e.get(key);
    }

    @Deprecated
    private String a(String report, JimuReportAutoExportVO jimuReportAutoExportVO) {
        if (StringUtils.isEmpty((CharSequence)report)) {
            return "";
        }
        Object token = jimuReportAutoExportVO.getToken();
        if (OkConvertUtils.isNotEmpty(token)) {
            token = "token=" + (String)token;
            report = ((String)report).contains("?") ? (String)report + "&" + (String)token : (String)report + "?" + (String)token;
        }
        return report;
    }

    @Deprecated
    private String a(Map<String, String> params) {
        StringBuilder sb = new StringBuilder();
        params.forEach((key, value) -> {
            if (OkConvertUtils.isNotEmpty(value)) {
                sb.append((String)key).append("=").append((String)value).append(",");
            }
        });
        if (OkConvertUtils.isNotEmpty(sb.toString())) {
            return sb.substring(0, sb.length() - 1);
        }
        return "";
    }

    public String getAtoExportDownloadPath() {
        Object downloadPath = this.automateConfigBean.getExport().getDownloadPath();
        if (OkConvertUtils.isEmpty(downloadPath)) {
            String sysDir = new File(System.getProperty("user.dir")).getParent();
            if (OkConvertUtils.isEmpty(sysDir)) {
                sysDir = System.getProperty("user.dir");
            }
            downloadPath = sysDir + c;
        } else if (!((String)downloadPath).endsWith(File.separator) && !((String)downloadPath).endsWith("\\")) {
            downloadPath = (String)downloadPath + File.separator;
        }
        return downloadPath;
    }

    @Deprecated
    private String b(JimuReportAutoExportVO jimuReportAutoExportVO) {
        if (OkConvertUtils.isNotEmpty(this.automateConfigBean.getExport().getJimuViewPath())) {
            return this.automateConfigBean.getExport().getJimuViewPath();
        }
        Object predictedJmViewUrl = jimuReportAutoExportVO.getDomain();
        if (null != predictedJmViewUrl && !((String)predictedJmViewUrl).isEmpty()) {
            predictedJmViewUrl = (String)predictedJmViewUrl + (!((String)predictedJmViewUrl).endsWith("/") ? "/" : "");
        } else {
            Environment env = JimuSpringContextUtils.getApplicationContext().getEnvironment();
            String port = env.getProperty("server.port");
            predictedJmViewUrl = "http://127.0.0.1:" + port + "/";
        }
        predictedJmViewUrl = (String)predictedJmViewUrl + "jmreport/view/";
        return predictedJmViewUrl;
    }

    private void c(JimuReportAutoExportVO vo) {
        String batchNo = vo.getBatchNo();
        SimpleDateFormat datetimeFormat = ExpressUtil.getDatetimeFormat();
        String requestTime = DateUtils.b(DateUtils.a(batchNo.substring(0, batchNo.length() - 6), DateUtils.a("yyyyMMddHHmmss")), "yyyy-MM-dd HH:mm");
        Object title = "\u81ea\u52a8\u5bfc\u51fa\u62a5\u8868\u6210\u529f";
        String taskName = "";
        if (OkConvertUtils.isNotEmpty(vo.getExportFrom()) && "job".equalsIgnoreCase(vo.getExportFrom())) {
            taskName = vo.getFromName();
            title = "[" + vo.getFromName() + "]\u5b9a\u65f6\u5bfc\u51fa\u62a5\u8868\u6210\u529f";
        }
        StringBuilder msg = new StringBuilder(String.format("\u60a8\u4e8e%s\u63d0\u4ea4\u7684\u81ea\u52a8\u62a5\u8868\u5bfc\u51fa\u4efb\u52a1%s\u5df2\u6210\u529f\u5b8c\u6210\u3002<br>", requestTime, taskName));
        Object downloadLink = "";
        Object currentDomain = vo.getDomain();
        if (OkConvertUtils.isNotEmpty(currentDomain)) {
            if (!((String)currentDomain).endsWith("/")) {
                currentDomain = (String)currentDomain + "/";
            }
            downloadLink = (String)currentDomain + "jmreport/auto/export/download/" + batchNo + "/" + org.jeecg.modules.jmreport.automate.a.a.a(vo.getExportLogId(), batchNo);
        }
        if (OkConvertUtils.isNotEmpty(downloadLink)) {
            msg.append(String.format("\u8bf7\u70b9\u51fb\u4ee5\u4e0b\u94fe\u63a5\u4e0b\u8f7d\u62a5\u8868\u6587\u4ef6\uff1a<br><a href='%s'>%s</a>", downloadLink, downloadLink));
        }
        if (OkConvertUtils.isNotEmpty(vo.getFileSyncedPath())) {
            msg.append(String.format("\u5bfc\u51fa\u7684\u62a5\u8868\u5df2\u7ecf\u4e0a\u4f20\u81f3\u60a8\u914d\u7f6e\u7684\u6587\u4ef6\u670d\u52a1\u5668,\u6587\u4ef6\u5730\u5740\uff1a<a href='%s'>%s</a><br>", vo.getFileSyncedPath(), vo.getFileSyncedPath()));
        }
        this.mailHandler.a(vo.getReceiverEmail(), (String)title + requestTime, msg.toString());
    }

    public static String a(String logId, String batchNo) {
        if (OkConvertUtils.isEmpty(logId) || OkConvertUtils.isEmpty(batchNo)) {
            throw new JimuReportException("\u4e0b\u8f7d\u4ee4\u724c\u751f\u6210\u5931\u8d25");
        }
        try {
            String originContent = logId + batchNo.substring(batchNo.length() - 6);
            b.debug("\u4ee4\u724c\u539f\u6587:{}", (Object)originContent);
            byte[] encrypted = org.jeecg.modules.jmreport.common.util.g.b(originContent);
            return Base64.getUrlEncoder().encodeToString(encrypted);
        }
        catch (Exception e) {
            throw new JimuReportException(e);
        }
    }

    private void a(JimuReportAutoExportVO vo, String errorReason) {
        String batchNo = vo.getBatchNo();
        SimpleDateFormat datetimeFormat = ExpressUtil.getDatetimeFormat();
        String requestTime = DateUtils.b(DateUtils.a(batchNo.substring(0, batchNo.length() - 6), DateUtils.a("yyyyMMddHHmmss")), "yyyy-MM-dd HH:mm");
        Object title = "\u81ea\u52a8\u5bfc\u51fa\u62a5\u8868\u5931\u8d25";
        String taskName = "";
        if (OkConvertUtils.isNotEmpty(vo.getExportFrom()) && "job".equalsIgnoreCase(vo.getExportFrom())) {
            taskName = vo.getFromName();
            title = "[" + vo.getFromName() + "]\u5b9a\u65f6\u5bfc\u51fa\u62a5\u8868\u5931\u8d25";
        }
        if (OkConvertUtils.isNotEmpty(errorReason)) {
            errorReason = "\u56e0" + (String)errorReason + "\u539f\u56e0";
        }
        String msg = String.format("\u5f88\u62b1\u6b49\uff0c\u60a8\u4e8e%s\u63d0\u4ea4\u7684\u62a5\u8868\u5bfc\u51fa\u4efb\u52a1%s\u6267\u884c\u5931\u8d25\uff0c\u5931\u8d25\u539f\u56e0%s\u3002", requestTime, taskName, errorReason);
        this.mailHandler.a(vo.getReceiverEmail(), (String)title + requestTime, msg);
    }

    @Scheduled(cron="0 0 0/1 * * ?")
    public void a() {
        int expiredDay = this.automateConfigBean.getExport().getExpired();
        if (expiredDay <= 0) {
            return;
        }
        File downloadDir = new File(this.getAtoExportDownloadPath());
        if (!downloadDir.exists() || downloadDir.isFile()) {
            return;
        }
        Date currentTime = new Date();
        File[] expiredExportDirs = downloadDir.listFiles((dir, name) -> name.length() > 6 && org.jeecg.modules.jmreport.automate.a.a.a(name, currentTime, expiredDay));
        if (null == expiredExportDirs || expiredExportDirs.length <= 0) {
            return;
        }
        ArrayList<String> willDelDirs = new ArrayList<String>();
        for (File exportDir : expiredExportDirs) {
            if (!exportDir.exists() || !exportDir.isDirectory()) continue;
            willDelDirs.add(exportDir.getAbsolutePath());
        }
        for (String dir2 : willDelDirs) {
            i.a(dir2);
        }
    }

    private static boolean a(String srcStr, Date time, int expiredHour) {
        try {
            srcStr = FilenameUtils.getBaseName((String)srcStr);
            if (null == srcStr || srcStr.length() <= 6) {
                return false;
            }
            Date dirCreateTime = DateUtils.b(srcStr = srcStr.substring(0, srcStr.length() - 6), "yyyyMMddHHmmss");
            return DateUtils.a(DateUtils.DiffType.b, time, dirCreateTime) > (long)expiredHour;
        }
        catch (NumberFormatException | ParseException e) {
            return false;
        }
    }

    private static class a
    implements MultipartFile {
        private final File a;
        private final String b;
        private final String c;

        public a(File file, String name, String contentType) {
            this.a = file;
            this.b = name;
            this.c = contentType;
        }

        public String getName() {
            return this.b;
        }

        public String getOriginalFilename() {
            return this.a.getName();
        }

        public String getContentType() {
            return this.c;
        }

        public boolean isEmpty() {
            return this.a.length() == 0L;
        }

        public long getSize() {
            return this.a.length();
        }

        public byte[] getBytes() throws IOException {
            try (FileInputStream fis = new FileInputStream(this.a);){
                byte[] byArray = this.a(fis);
                return byArray;
            }
        }

        public InputStream getInputStream() throws IOException {
            return Files.newInputStream(this.a.toPath(), new OpenOption[0]);
        }

        public void transferTo(File dest) throws IOException {
            try (InputStream in = this.getInputStream();
                 OutputStream out = Files.newOutputStream(dest.toPath(), new OpenOption[0]);){
                int bytesRead;
                byte[] buffer = new byte[1024];
                while ((bytesRead = in.read(buffer)) != -1) {
                    out.write(buffer, 0, bytesRead);
                }
            }
        }

        private byte[] a(InputStream inputStream) throws IOException {
            int bytesRead;
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] data = new byte[1024];
            while ((bytesRead = inputStream.read(data, 0, data.length)) != -1) {
                buffer.write(data, 0, bytesRead);
            }
            return buffer.toByteArray();
        }
    }
}
