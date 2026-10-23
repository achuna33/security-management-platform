/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  jakarta.servlet.http.HttpServletRequest
 *  lombok.Generated
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.beans.factory.annotation.Autowired
 *  org.springframework.web.bind.annotation.DeleteMapping
 *  org.springframework.web.bind.annotation.GetMapping
 *  org.springframework.web.bind.annotation.PathVariable
 *  org.springframework.web.bind.annotation.PostMapping
 *  org.springframework.web.bind.annotation.RequestBody
 *  org.springframework.web.bind.annotation.RequestMapping
 *  org.springframework.web.bind.annotation.RequestMethod
 *  org.springframework.web.bind.annotation.RequestParam
 *  org.springframework.web.bind.annotation.RestController
 *  org.springframework.web.context.request.RequestAttributes
 *  org.springframework.web.context.request.RequestContextHolder
 *  org.springframework.web.context.request.ServletRequestAttributes
 */
package org.jeecg.modules.jmreport.automate.b;

import jakarta.servlet.http.HttpServletRequest;
import lombok.Generated;
import org.jeecg.modules.jmreport.automate.model.JimuReportAutoExportVO;
import org.jeecg.modules.jmreport.automate.service.IJimuReportAutoService;
import org.jeecg.modules.jmreport.common.annotation.JimuNoLoginRequired;
import org.jeecg.modules.jmreport.common.annotation.Logical;
import org.jeecg.modules.jmreport.common.annotation.RequiresRoles;
import org.jeecg.modules.jmreport.common.vo.Result;
import org.jeecg.modules.jmreport.desreport.dao.JimuReportExportLogDao;
import org.jeecg.modules.jmreport.desreport.entity.JimuReportExportJob;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@RestController(value="jimuReportAutoController")
@RequestMapping(value={"/jmreport/auto"})
public class a {
    @Generated
    private static final Logger a = LoggerFactory.getLogger(a.class);
    @Autowired
    IJimuReportAutoService jimuReportAutoService;
    @Autowired
    JimuReportExportLogDao jimuReportExportLogDao;

    @JimuNoLoginRequired
    @RequestMapping(value={"/export"}, method={RequestMethod.POST})
    @RequiresRoles(value={"admin", "lowdeveloper"}, logical=Logical.OR)
    public Result<?> a(@RequestBody JimuReportAutoExportVO jimuReportAutoExportVO) {
        a.info("============\u8c03\u7528python\u62a5\u8868\u81ea\u52a8\u5bfc\u51fa==========");
        String currentDomain = org.jeecg.modules.jmreport.automate.b.a.a(org.jeecg.modules.jmreport.automate.b.a.getRequest());
        jimuReportAutoExportVO.setDomain(currentDomain);
        jimuReportAutoExportVO.setExportFrom("api");
        a.info("\u62a5\u8868\u81ea\u52a8\u5bfc\u51fa\u53c2\u6570\uff0cjimuReportAutoExportVO = {}", (Object)jimuReportAutoExportVO);
        a.info("\u62a5\u8868\u81ea\u52a8\u5bfc\u51fa\u53c2\u6570\uff0ccurrentDomain = {}", (Object)currentDomain);
        return this.jimuReportAutoService.autoExport(jimuReportAutoExportVO);
    }

    @Deprecated
    @RequestMapping(value={"/export/plugin"}, method={RequestMethod.POST})
    @RequiresRoles(value={"admin", "lowdeveloper"}, logical=Logical.OR)
    public Result<?> b(@RequestBody JimuReportAutoExportVO jimuReportAutoExportVO) {
        a.debug("============\u62a5\u8868\u81ea\u52a8\u5bfc\u51fa==========");
        return Result.error("\u63d2\u4ef6\u5bfc\u51fa\u65b9\u6848\u5df2\u5f03\u7528,\u8bf7\u4f7f\u7528\u63a5\u53e3\uff1a/jmreport/auto/export");
    }

    @GetMapping(value={"/export/logs/query"})
    public Result<?> a(@RequestParam(name="pageNo", defaultValue="1") Integer pageNo, @RequestParam(name="pageSize", defaultValue="10") Integer pageSize, @RequestParam(name="batchNo", required=false) String batchNo, @RequestParam(name="fromId", required=false) String fromId) {
        return this.jimuReportAutoService.queryExportLogs(pageNo, pageSize, batchNo, fromId);
    }

    @DeleteMapping(value={"/export/logs"})
    public Result<?> a(HttpServletRequest request, @RequestParam(name="id", required=true) String id) {
        return this.jimuReportAutoService.deleteExportLog(id);
    }

    @GetMapping(value={"/export/download/{batchNo}"})
    public Result<?> a(@PathVariable(value="batchNo") String batchNo) {
        a.debug("======\u538b\u7f29\u5e76\u4e0b\u8f7d\u63a5\u53e3\u5b9e\u73b0=====");
        return this.jimuReportAutoService.download(batchNo, null);
    }

    @JimuNoLoginRequired
    @GetMapping(value={"/export/download/{batchNo}/{signature}"})
    public Result<?> a(@PathVariable(value="batchNo") String batchNo, @PathVariable(value="signature") String signature) {
        a.debug("======\u538b\u7f29\u5e76\u4e0b\u8f7d\u63a5\u53e3\u5b9e\u73b0=====");
        return this.jimuReportAutoService.download(batchNo, signature);
    }

    @GetMapping(value={"/export/job/query"})
    @RequiresRoles(value={"admin", "lowdeveloper"}, logical=Logical.OR)
    public Result<?> a(@RequestParam(name="pageNo", defaultValue="1") Integer pageNo, @RequestParam(name="pageSize", defaultValue="10") Integer pageSize, @RequestParam(name="name", required=false) String name) {
        return this.jimuReportAutoService.queryExportJob(pageNo, pageSize, name);
    }

    @PostMapping(value={"/export/job/save"})
    @RequiresRoles(value={"admin", "lowdeveloper"}, logical=Logical.OR)
    public Result<?> a(@RequestBody JimuReportExportJob jimuReportExportJob) {
        return this.jimuReportAutoService.saveExportJob(jimuReportExportJob);
    }

    @GetMapping(value={"/export/job/get"})
    @RequiresRoles(value={"admin", "lowdeveloper"}, logical=Logical.OR)
    public Result<?> b(@RequestParam(value="id") String id) {
        return this.jimuReportAutoService.getExportJobDetail(id);
    }

    @DeleteMapping(value={"/export/job/delete"})
    @RequiresRoles(value={"admin", "lowdeveloper"}, logical=Logical.OR)
    public Result<?> c(@RequestParam(name="id") String id) {
        Result<?> result = this.jimuReportAutoService.deleteExportJob(id);
        result.setSuccess(true);
        result.setMessage("\u5220\u9664\u6210\u529f\uff01");
        return result;
    }

    @PostMapping(value={"/export/job/status/update"})
    @RequiresRoles(value={"admin", "lowdeveloper"}, logical=Logical.OR)
    public Result<?> b(@RequestBody JimuReportExportJob jimuReportExportJob) {
        return this.jimuReportAutoService.updateExportJobStatus(jimuReportExportJob);
    }

    @PostMapping(value={"/export/job/run/{jobId}"})
    @RequiresRoles(value={"admin", "lowdeveloper"}, logical=Logical.OR)
    public Result<?> d(@PathVariable(value="jobId") String jobId) {
        return this.jimuReportAutoService.runNow(jobId);
    }

    private static String a(HttpServletRequest request) {
        String scheme = request.getScheme();
        String serverName = request.getServerName();
        int port = request.getServerPort();
        String contextPath = request.getContextPath();
        StringBuilder sb = new StringBuilder();
        sb.append(scheme).append("://").append(serverName);
        if (port != 80 && port != 443) {
            sb.append(":").append(port);
        }
        sb.append(contextPath);
        return sb.toString();
    }

    private static HttpServletRequest getRequest() {
        RequestAttributes ra = RequestContextHolder.getRequestAttributes();
        ServletRequestAttributes sra = (ServletRequestAttributes)ra;
        return sra.getRequest();
    }
}
