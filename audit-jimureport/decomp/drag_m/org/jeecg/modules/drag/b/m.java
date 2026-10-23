/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  jakarta.servlet.http.HttpServletRequest
 *  lombok.Generated
 *  org.jeecg.modules.jmreport.common.annotation.JimuNoLoginRequired
 *  org.jeecg.modules.jmreport.config.JmReportBaseConfig
 *  org.jeecg.modules.jmreport.config.client.JmReportTokenClient
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.beans.factory.annotation.Autowired
 *  org.springframework.context.annotation.Lazy
 *  org.springframework.web.bind.annotation.PostMapping
 *  org.springframework.web.bind.annotation.RequestBody
 *  org.springframework.web.bind.annotation.RequestMapping
 *  org.springframework.web.bind.annotation.RequestMethod
 *  org.springframework.web.bind.annotation.RequestParam
 *  org.springframework.web.bind.annotation.RestController
 */
package org.jeecg.modules.drag.b;

import jakarta.servlet.http.HttpServletRequest;
import java.text.MessageFormat;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import lombok.Generated;
import org.jeecg.modules.drag.config.common.Result;
import org.jeecg.modules.drag.config.page.DragPage;
import org.jeecg.modules.drag.entity.OnlDragPage;
import org.jeecg.modules.drag.service.IOnlDragDataSourceService;
import org.jeecg.modules.drag.service.IOnlDragPageService;
import org.jeecg.modules.drag.util.a;
import org.jeecg.modules.drag.util.f;
import org.jeecg.modules.drag.util.h;
import org.jeecg.modules.drag.util.l;
import org.jeecg.modules.jmreport.common.annotation.JimuNoLoginRequired;
import org.jeecg.modules.jmreport.config.JmReportBaseConfig;
import org.jeecg.modules.jmreport.config.client.JmReportTokenClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController(value="onlDragPageController")
@RequestMapping(value={"/drag/page"})
public class m {
    @Generated
    private static final Logger b = LoggerFactory.getLogger(m.class);
    private final IOnlDragPageService c;
    @Lazy
    @Autowired
    private JmReportTokenClient onlDragTokenClient;
    @Autowired
    private JmReportBaseConfig jmBaseConfig;
    @Autowired
    private IOnlDragDataSourceService onlDragDataSourceService;
    @Autowired
    private f redisUtil;
    public static ExecutorService a = new ThreadPoolExecutor(0, Integer.MAX_VALUE, 60L, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());
    private Map<String, Integer> d = new HashMap<String, Integer>();

    @RequestMapping(value={"/list"}, method={RequestMethod.GET})
    public Result<DragPage<OnlDragPage>> a(OnlDragPage onlDragPage, @RequestParam(name="pageNo", defaultValue="1") Integer pageNo, @RequestParam(name="pageSize", defaultValue="10") Integer pageSize, HttpServletRequest req) {
        Result<DragPage<OnlDragPage>> result = new Result<DragPage<OnlDragPage>>();
        String username = this.onlDragTokenClient.getUsername(req);
        String izTemplate = onlDragPage.getIzTemplate();
        String lowAppId = l.c(req);
        if ("created".equals(this.jmBaseConfig.getSaasMode())) {
            if (!"1".equals(izTemplate)) {
                onlDragPage.setCreateBy(username);
            }
        } else if ("tenant".equals(this.jmBaseConfig.getSaasMode())) {
            int tenantId = h.b(l.b(req));
            if (!"1".equals(izTemplate)) {
                onlDragPage.setTenantId(tenantId);
            }
        }
        if (h.d((Object)onlDragPage.getName())) {
            String name = onlDragPage.getName();
            onlDragPage.setName(org.jeecg.modules.drag.util.a.b(name));
        }
        if (h.d((Object)lowAppId)) {
            onlDragPage.setLowAppId(lowAppId);
        }
        Integer delFlag = onlDragPage.getDelFlag();
        onlDragPage.setDelFlag(h.a((Object)delFlag, (int)org.jeecg.modules.drag.a.a.h));
        DragPage<OnlDragPage> pageList = this.c.pageList(onlDragPage, pageNo, pageSize);
        result.setResult(pageList);
        return result;
    }

    @JimuNoLoginRequired
    @RequestMapping(value={"/queryTemplateList"}, method={RequestMethod.GET})
    public Result<DragPage<OnlDragPage>> b(OnlDragPage onlDragPage, @RequestParam(name="pageNo", defaultValue="1") Integer pageNo, @RequestParam(name="pageSize", defaultValue="10") Integer pageSize, HttpServletRequest req) {
        Result<DragPage<OnlDragPage>> result = new Result<DragPage<OnlDragPage>>();
        if (h.d((Object)onlDragPage.getName())) {
            String name = onlDragPage.getName();
            onlDragPage.setName(org.jeecg.modules.drag.util.a.b(name));
        }
        onlDragPage.setIzTemplate("1");
        onlDragPage.setDelFlag(org.jeecg.modules.drag.a.a.h);
        onlDragPage.setTenantId(null);
        DragPage<OnlDragPage> pageList = this.c.pageList(onlDragPage, pageNo, pageSize);
        result.setResult(pageList);
        return result;
    }

    @PostMapping(value={"/add"})
    public Result<OnlDragPage> a(@RequestBody OnlDragPage onlDragPage, HttpServletRequest request) {
        Result<OnlDragPage> result = new Result<OnlDragPage>();
        try {
            result = this.a(request, result, onlDragPage);
            if (!result.isSuccess()) {
                return result;
            }
            String lowAppId = l.c(request);
            String tenantId = l.b(request);
            if (h.d((Object)lowAppId)) {
                onlDragPage.setLowAppId(lowAppId);
            }
            if (h.d((Object)tenantId)) {
                onlDragPage.setTenantId(org.jeecg.modules.drag.util.a.a(tenantId, 0));
            }
            onlDragPage.setDelFlag(org.jeecg.modules.drag.a.a.h);
            onlDragPage.setUpdateCount(1);
            this.c.addOnlPage(onlDragPage);
            result.setResult(onlDragPage);
            result.success("\u6dfb\u52a0\u6210\u529f\uff01");
        }
        catch (Exception e) {
            result.error500("\u64cd\u4f5c\u5931\u8d25");
        }
        return result;
    }

    @PostMapping(value={"/edit"})
    public Result<OnlDragPage> b(@RequestBody OnlDragPage onlDragPage, HttpServletRequest request) {
        Result<OnlDragPage> result = new Result<OnlDragPage>();
        OnlDragPage onlDragPageEntity = this.c.getById(onlDragPage.getId());
        if (!(result = this.a(request, result, onlDragPageEntity)).isSuccess()) {
            return result;
        }
        if (onlDragPageEntity == null) {
            result.error500("\u672a\u627e\u5230\u5bf9\u5e94\u5b9e\u4f53");
        } else {
            onlDragPage.setLowAppId(onlDragPageEntity.getLowAppId());
            this.c.editOnlPageById(onlDragPage);
            if (onlDragPage.getUpdateCount() != null) {
                onlDragPage.setUpdateCount(onlDragPage.getUpdateCount() + 1);
            }
            result.setResult(onlDragPage);
            result.success("\u4fee\u6539\u6210\u529f!");
        }
        return result;
    }

    @PostMapping(value={"/saveCompToPage"})
    public Result<OnlDragPage> c(@RequestBody OnlDragPage onlDragPage, HttpServletRequest request) {
        Result<OnlDragPage> result = new Result<OnlDragPage>();
        OnlDragPage onlDragPageEntity = this.c.getById(onlDragPage.getId());
        if (!(result = this.a(request, result, onlDragPage)).isSuccess()) {
            return result;
        }
        if (onlDragPageEntity == null) {
            result.error500("\u672a\u627e\u5230\u5bf9\u5e94\u5b9e\u4f53");
        } else {
            onlDragPage.setLowAppId(onlDragPageEntity.getLowAppId());
            this.c.saveCompToPage(onlDragPage);
            result.setResult(onlDragPage);
            result.success("\u64cd\u4f5c\u6210\u529f!");
        }
        return result;
    }

    @RequestMapping(value={"/delete"}, method={RequestMethod.DELETE})
    public Result<?> a(@RequestParam(name="id", required=true) String id) {
        this.c.removeOne(id);
        return Result.OK("\u5220\u9664\u6210\u529f");
    }

    @RequestMapping(value={"/recoveryDelete"}, method={RequestMethod.POST})
    public Result<?> b(@RequestParam(name="id", required=true) String id) {
        this.c.recoveryDelete(id);
        return Result.OK("\u8fd8\u539f\u6210\u529f");
    }

    @RequestMapping(value={"/physicalDelete"}, method={RequestMethod.DELETE})
    public Result<?> c(@RequestParam(name="id", required=true) String id) {
        this.c.deleteOne(id);
        return Result.OK("\u5f7b\u5e95\u5220\u9664\u6210\u529f");
    }

    @RequestMapping(value={"/clearRecovery"}, method={RequestMethod.POST})
    public Result<?> a(HttpServletRequest req) {
        String username = this.onlDragTokenClient.getUsername(req);
        String pageType = req.getParameter("pageType");
        OnlDragPage onlDragPage = new OnlDragPage();
        if ("created".equals(this.jmBaseConfig.getSaasMode())) {
            onlDragPage.setCreateBy(username);
        } else if ("tenant".equals(this.jmBaseConfig.getSaasMode())) {
            int tenantId = h.b(l.b(req));
            onlDragPage.setTenantId(tenantId);
        }
        onlDragPage.setDelFlag(org.jeecg.modules.drag.a.a.g);
        if (h.d((Object)pageType)) {
            onlDragPage.setStyle(pageType);
        }
        this.c.clearRecovery(onlDragPage);
        return Result.OK("\u6e05\u7a7a\u56de\u6536\u7ad9\u6210\u529f");
    }

    @JimuNoLoginRequired
    @RequestMapping(value={"/queryById"}, method={RequestMethod.GET})
    public Result<OnlDragPage> d(@RequestParam(name="id", required=true) String id) {
        Result<OnlDragPage> result = new Result<OnlDragPage>();
        OnlDragPage oneOnlPage = this.c.getOneOnlPage(id);
        if (oneOnlPage != null) {
            // empty if block
        }
        result.setResult(oneOnlPage);
        result.setSuccess(true);
        return result;
    }

    @RequestMapping(value={"/queryPageById"}, method={RequestMethod.GET})
    public Result<OnlDragPage> a(@RequestParam(name="id", required=true) String id, HttpServletRequest request) {
        Result<OnlDragPage> result = new Result<OnlDragPage>();
        OnlDragPage onlDragPage = this.c.getPageById(id);
        if (onlDragPage == null) {
            result.error500("\u672a\u627e\u5230\u5bf9\u5e94\u5b9e\u4f53");
        } else {
            result.setResult(onlDragPage);
            result.setSuccess(true);
        }
        return result;
    }

    @RequestMapping(value={"/copyPage"}, method={RequestMethod.GET})
    public Result<OnlDragPage> b(@RequestParam(name="id", required=true) String id, HttpServletRequest req) {
        Result<OnlDragPage> result = new Result<OnlDragPage>();
        OnlDragPage onlDragPage = this.c.getById(id);
        if (onlDragPage == null) {
            result.error500("\u672a\u627e\u5230\u5bf9\u5e94\u5b9e\u4f53");
        } else {
            int tenantId = h.b(l.b(req));
            String lowAppId = l.c(req);
            String username = this.onlDragTokenClient.getUsername(req);
            onlDragPage.setTenantId(tenantId);
            onlDragPage.setLowAppId(lowAppId);
            onlDragPage.setCreateBy(username);
            OnlDragPage oneOnlPage = this.c.copyPage(onlDragPage);
            result.setResult(oneOnlPage);
            result.setSuccess(true);
        }
        return result;
    }

    @RequestMapping(value={"/getShareInfo"}, method={RequestMethod.GET})
    public Result<Map> a(@RequestParam(name="id", required=true) String id, @RequestParam(name="type", required=true) String type) {
        Result<Map> result = new Result<Map>();
        Map map = this.c.getShareInfo(id, type);
        result.setResult(map);
        result.setSuccess(true);
        return result;
    }

    @RequestMapping(value={"/getCount"}, method={RequestMethod.GET})
    public Result<Map> getCount() {
        Result<Map> result = new Result<Map>();
        Map<String, Integer> map = this.c.getCount();
        Integer tableNum = this.onlDragDataSourceService.getTableNum();
        map.put("tableNum", tableNum);
        result.setResult(map);
        result.setSuccess(true);
        return result;
    }

    private Result<OnlDragPage> a(HttpServletRequest request, Result<OnlDragPage> result, OnlDragPage onlDragPage) {
        if (org.jeecg.modules.drag.util.a.b(request)) {
            int tableNum = this.onlDragDataSourceService.getTableNum();
            if (tableNum >= 1000) {
                String encodedString = "5L+d5a2Y5aSx6LSl77yM5YWN6LS554mI5pyA5aSa5pSv5oyBezB95Liq5pWw5o2u5bqT6KGoIQ==";
                byte[] decodedBytes = Base64.getDecoder().decode(encodedString);
                String decodedString = new String(decodedBytes);
                String tipMsg = MessageFormat.format(decodedString, 1000);
                result.setMessage(tipMsg);
                result.setSuccess(false);
                return result;
            }
            Map<String, Integer> countMap = this.c.getCount();
            String type = onlDragPage.getStyle();
            if ("bigScreen".equals(type)) {
                Integer bigScreenNum = countMap.get("bigScreenNum");
                if (bigScreenNum >= 1000) {
                    String encodedString = "5L+d5a2Y5aSx6LSl77yM5YWN6LS554mI5pyA5aSa5Yib5bu6ezB95Liq5aSn5bGPIQ==";
                    byte[] decodedBytes = Base64.getDecoder().decode(encodedString);
                    String decodedString = new String(decodedBytes);
                    String tipMsg = MessageFormat.format(decodedString, 1000);
                    result.setMessage(tipMsg);
                    result.setSuccess(false);
                    return result;
                }
            } else {
                Integer count = countMap.get("pageNum");
                if (count >= 5000) {
                    String encodedString = "5L+d5a2Y5aSx6LSl77yM5YWN6LS554mI5pyA5aSa5Yib5bu6ezB95Liq5Luq6KGo55uYIQ==";
                    byte[] decodedBytes = Base64.getDecoder().decode(encodedString);
                    String decodedString = new String(decodedBytes);
                    String tipMsg = MessageFormat.format(decodedString, 5000);
                    result.setMessage(tipMsg);
                    result.setSuccess(false);
                    return result;
                }
            }
        }
        return result;
    }

    @JimuNoLoginRequired
    @RequestMapping(value={"/addVisitsNumber"}, method={RequestMethod.GET})
    public Result<?> e(@RequestParam(name="id", required=true) String id) {
        int count = this.d.getOrDefault(id, 0) + 1;
        this.d.put(id, count);
        if (count % 10 == 0) {
            a.execute(() -> this.c.updateVisitsNum(id, count));
            this.d.remove(id);
        }
        return Result.ok("\u4eea\u8868\u76d8\u8bbf\u95ee\u6b21\u6570+1\u6b21");
    }

    @RequestMapping(value={"/refreshCache"})
    public Result<?> a() {
        Result result = new Result();
        this.redisUtil.c("drag:cache:page");
        this.redisUtil.c("drag:cache:dataset");
        return result;
    }

    @Generated
    public m(IOnlDragPageService onlPageService, JmReportTokenClient onlDragTokenClient, JmReportBaseConfig jmBaseConfig, IOnlDragDataSourceService onlDragDataSourceService, f redisUtil, Map<String, Integer> accessDragCounts) {
        this.c = onlPageService;
        this.onlDragTokenClient = onlDragTokenClient;
        this.jmBaseConfig = jmBaseConfig;
        this.onlDragDataSourceService = onlDragDataSourceService;
        this.redisUtil = redisUtil;
        this.d = accessDragCounts;
    }
}
