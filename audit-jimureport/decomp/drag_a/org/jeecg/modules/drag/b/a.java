/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  com.fasterxml.jackson.databind.ObjectMapper
 *  jakarta.servlet.http.HttpServletRequest
 *  jakarta.servlet.http.HttpServletResponse
 *  lombok.Generated
 *  org.apache.commons.logging.Log
 *  org.apache.commons.logging.LogFactory
 *  org.jeecg.modules.jmreport.common.annotation.JimuNoLoginRequired
 *  org.jeecg.modules.jmreport.config.JmReportBaseConfig
 *  org.jeecg.modules.jmreport.config.client.JmReportTokenClient
 *  org.jeecg.modules.jmreport.config.vo.GaoDeApi
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.beans.factory.annotation.Autowired
 *  org.springframework.context.annotation.Lazy
 *  org.springframework.http.HttpHeaders
 *  org.springframework.stereotype.Controller
 *  org.springframework.web.bind.annotation.PathVariable
 *  org.springframework.web.bind.annotation.RequestMapping
 *  org.springframework.web.bind.annotation.RequestParam
 */
package org.jeecg.modules.drag.b;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.HashMap;
import java.util.Map;
import java.util.stream.Collectors;
import lombok.Generated;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.jeecg.modules.drag.service.IOnlDragShareService;
import org.jeecg.modules.drag.util.h;
import org.jeecg.modules.drag.util.i;
import org.jeecg.modules.drag.util.n;
import org.jeecg.modules.jmreport.common.annotation.JimuNoLoginRequired;
import org.jeecg.modules.jmreport.config.JmReportBaseConfig;
import org.jeecg.modules.jmreport.config.client.JmReportTokenClient;
import org.jeecg.modules.jmreport.config.vo.GaoDeApi;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller(value="dragIndexController")
@RequestMapping(value={"/jimubi", "/drag"})
public class a {
    @Generated
    private static final Logger d = LoggerFactory.getLogger(a.class);
    private static final Log e = LogFactory.getLog(a.class);
    public static final String a = "pageId";
    public static final String b = "compName";
    public static final String c = "style";
    @Lazy
    @Autowired
    private JmReportTokenClient onlDragTokenClient;
    @Autowired
    private JmReportBaseConfig jmBaseConfig;
    @Autowired
    private IOnlDragShareService onlDragShareService;

    @RequestMapping(value={"/index"})
    public void a(HttpServletRequest request, HttpServletResponse response, @RequestParam(name="pageId", required=false, defaultValue="") String id, @RequestParam(name="token", required=false, defaultValue="") String token) throws Exception {
        this.onlDragTokenClient.verifyToken(request);
        HashMap<String, String> content = new HashMap<String, String>(5);
        boolean dataSourceSafe = this.jmBaseConfig.getFirewall() != null ? this.jmBaseConfig.getFirewall().getDataSourceSafe() : true;
        String domainUrl = org.jeecg.modules.drag.util.a.a(request);
        content.put("token", token);
        content.put("domainURL", domainUrl);
        content.put("dataSourceSafe", String.valueOf(dataSourceSafe));
        content.put(a, id);
        content.put(b, "DragEngine");
        content.put(c, "drag");
        this.a(request, response, content, "templates/drag/view/index.ftl");
    }

    @RequestMapping(value={"/bigindex"})
    public void b(HttpServletRequest request, HttpServletResponse response, @RequestParam(name="pageId", required=false, defaultValue="") String id, @RequestParam(name="token", required=false, defaultValue="") String token) throws Exception {
        this.onlDragTokenClient.verifyToken(request);
        HashMap<String, String> content = new HashMap<String, String>(5);
        boolean dataSourceSafe = this.jmBaseConfig.getFirewall() != null ? this.jmBaseConfig.getFirewall().getDataSourceSafe() : true;
        String domainUrl = org.jeecg.modules.drag.util.a.a(request);
        content.put("token", token);
        content.put("domainURL", domainUrl);
        content.put("dataSourceSafe", String.valueOf(dataSourceSafe));
        content.put(a, id);
        content.put(b, "DragEngine");
        content.put(c, "bigScreen");
        this.a(request, response, content, "templates/drag/view/index.ftl");
    }

    @JimuNoLoginRequired
    @RequestMapping(value={"/view"})
    public void c(HttpServletRequest request, HttpServletResponse response, @RequestParam(name="pageId", required=false, defaultValue="") String id, @RequestParam(name="token", required=false, defaultValue="") String token) throws Exception {
        this.onlDragTokenClient.verifyToken(request);
        HashMap<String, String> content = new HashMap<String, String>(5);
        String domainUrl = org.jeecg.modules.drag.util.a.a(request);
        content.put("domainURL", domainUrl);
        content.put("token", token);
        content.put(a, id);
        content.put(b, "ViewEngine");
        this.a(request, response, content, "templates/drag/view/index.ftl");
    }

    @RequestMapping(value={"/share"})
    public void d(HttpServletRequest request, HttpServletResponse response, @RequestParam(name="pageId", required=false, defaultValue="") String id, @RequestParam(name="token", required=false, defaultValue="") String token) throws Exception {
        this.onlDragTokenClient.verifyToken(request);
        HashMap<String, String> content = new HashMap<String, String>(5);
        String domainUrl = org.jeecg.modules.drag.util.a.a(request);
        content.put("domainURL", domainUrl);
        content.put(a, id);
        content.put(b, "ViewEngine");
        this.a(request, response, content, "templates/drag/view/index.ftl");
    }

    @JimuNoLoginRequired
    @RequestMapping(value={"/share/view/{id}"})
    public void e(HttpServletRequest request, HttpServletResponse response, @PathVariable(value="id") String id, @RequestParam(name="token", required=false, defaultValue="") String token) throws Exception {
        Boolean verifyToken = false;
        try {
            verifyToken = this.onlDragTokenClient.verifyToken(request);
        }
        catch (Exception e) {
            d.warn(e.getMessage(), (Throwable)e);
        }
        HashMap<String, Object> content = new HashMap<String, Object>(5);
        if (h.c((Object)token) || !verifyToken.booleanValue()) {
            verifyMap = this.onlDragShareService.verifyShareToken(id, request);
            boolean effectiveShareToken = (Boolean)verifyMap.get("effectiveToken");
            if (!effectiveShareToken) {
                content.put("errorMsg", verifyMap.get("errorMsg"));
                content.put("pageStyle", verifyMap.get("pageStyle"));
                this.a(request, response, content, "templates/drag/view/error.ftl");
                return;
            }
            if (verifyMap.containsKey("previewLock")) {
                content.put("previewLock", verifyMap.get("previewLock"));
            }
        } else {
            verifyMap = this.onlDragShareService.verifyPage(id, request);
            if (h.d(verifyMap) && verifyMap.containsKey("errorMsg")) {
                content.put("errorMsg", verifyMap.get("errorMsg"));
                content.put("pageStyle", verifyMap.get("pageStyle"));
                this.a(request, response, content, "templates/drag/view/error.ftl");
                return;
            }
        }
        String domainUrl = org.jeecg.modules.drag.util.a.a(request);
        content.put("domainURL", domainUrl);
        content.put("token", token);
        content.put(a, id);
        content.put(b, "ViewEngine");
        this.a(request, response, content, "templates/drag/view/index.ftl");
    }

    @RequestMapping(value={"/list"})
    public void a(HttpServletRequest request, HttpServletResponse response) throws Exception {
        d.debug(" --- \u8fdb\u5165\u4eea\u8868\u76d8\u8bbe\u8ba1\u5668\u5217\u8868\u5c55\u793a --- ");
        HashMap<String, Object> content = new HashMap<String, Object>(5);
        String token = this.onlDragTokenClient.getToken();
        String tenantId = this.onlDragTokenClient.getTenantId();
        content.put("token", token);
        content.put("tenantId", tenantId);
        content.put("hasExternalImpl", i.a());
        this.a(request, response, content, "templates/drag/list/list.ftl");
    }

    private void a(HttpServletRequest request, HttpServletResponse response, Map content, String viewName) throws Exception {
        try {
            GaoDeApi gaoDeApi;
            ObjectMapper objectMapper;
            HttpHeaders headers;
            if (h.a(content)) {
                content = new HashMap<String, Object>(5);
            }
            d.debug(" toPath content Config JSON : {}", (Object)content);
            Object customPrePath = this.jmBaseConfig.getCustomPrePath();
            d.debug("customPrePath: {}", customPrePath);
            if (h.d(customPrePath) && !((String)customPrePath).startsWith("/")) {
                customPrePath = "/" + (String)customPrePath;
            }
            content.put("base", request.getContextPath());
            content.put("customPrePath", h.a((String)customPrePath, ""));
            String signatureSecret = org.jeecg.modules.drag.util.a.a(this.jmBaseConfig);
            content.put("signatureSecret", signatureSecret);
            String tenantId = this.onlDragTokenClient.getTenantId();
            if (h.d((Object)tenantId)) {
                content.put("tenantId", tenantId);
            }
            if (h.d(headers = this.onlDragTokenClient.customApiHeader())) {
                Map<String, String> headerMap = headers.entrySet().stream().collect(Collectors.toMap(Map.Entry::getKey, e -> String.join((CharSequence)",", (Iterable)e.getValue())));
                objectMapper = new ObjectMapper();
                String headerJson = objectMapper.writeValueAsString(headerMap);
                String base64Str = h.f(headerJson);
                content.put("jimubiCustomHeader", base64Str);
            }
            if (h.d(gaoDeApi = this.jmBaseConfig.getGaoDeApi())) {
                objectMapper = new ObjectMapper();
                String jsonStr = objectMapper.writeValueAsString((Object)gaoDeApi);
                String gdBase64Str = h.f(jsonStr);
                content.put("jimubiGdConfig", gdBase64Str);
            }
        }
        catch (Exception e2) {
            d.error(e2.getMessage(), (Throwable)e2);
            content.put("message", e2.getMessage());
        }
        n.a(request, response, viewName, content);
    }

    @Generated
    public a(JmReportTokenClient onlDragTokenClient, JmReportBaseConfig jmBaseConfig, IOnlDragShareService onlDragShareService) {
        this.onlDragTokenClient = onlDragTokenClient;
        this.jmBaseConfig = jmBaseConfig;
        this.onlDragShareService = onlDragShareService;
    }
}
