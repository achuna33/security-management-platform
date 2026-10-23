/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  lombok.Generated
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.beans.factory.annotation.Autowired
 *  org.springframework.web.bind.annotation.GetMapping
 *  org.springframework.web.bind.annotation.PostMapping
 *  org.springframework.web.bind.annotation.RequestBody
 *  org.springframework.web.bind.annotation.RequestMapping
 *  org.springframework.web.bind.annotation.RequestParam
 *  org.springframework.web.bind.annotation.RestController
 */
package org.jeecg.modules.jmreport.desreport.a;

import java.util.List;
import lombok.Generated;
import org.jeecg.modules.jmreport.common.annotation.JimuNoLoginRequired;
import org.jeecg.modules.jmreport.common.vo.Result;
import org.jeecg.modules.jmreport.desreport.entity.JimuReportLink;
import org.jeecg.modules.jmreport.desreport.service.IJimuReportLinkService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController(value="jimuReportLinkController")
@RequestMapping(value={"/jmreport/link"})
public class f {
    @Generated
    private static final Logger a = LoggerFactory.getLogger(f.class);
    @Autowired
    private IJimuReportLinkService reportLinkService;

    @PostMapping(value={"/saveAndEdit"})
    public Result<String> a(@RequestBody JimuReportLink jimuReportLink) {
        Result<String> result = new Result<String>();
        String s = this.reportLinkService.saveAndEdit(jimuReportLink);
        result.setSuccess(true);
        result.setResult(s);
        return result;
    }

    @PostMapping(value={"/delete"})
    public Result<?> b(@RequestBody JimuReportLink jimuReportLink) {
        this.reportLinkService.removeById(jimuReportLink.getId());
        return Result.OK("\u5220\u9664\u6210\u529f!");
    }

    @JimuNoLoginRequired
    @GetMapping(value={"/queryByIds"})
    public Result<?> a(@RequestParam(name="ids", required=true) String ids) {
        List<JimuReportLink> jimuReportLinks = this.reportLinkService.queryByIds(ids);
        return Result.OK(jimuReportLinks);
    }

    @GetMapping(value={"/getLinkData"})
    public Result<?> a(@RequestParam(name="linkType") String linkType, @RequestParam(name="reportId") String reportId) {
        List<JimuReportLink> jimuReportLinks = this.reportLinkService.getLinkData(linkType, reportId);
        return Result.OK(jimuReportLinks);
    }
}
