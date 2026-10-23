/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  com.alibaba.fastjson.JSONArray
 *  com.alibaba.fastjson.JSONObject
 *  jakarta.servlet.http.HttpServletRequest
 *  lombok.Generated
 *  org.apache.commons.lang3.StringUtils
 *  org.jeecg.modules.jmreport.common.annotation.JimuNoLoginRequired
 *  org.jeecg.modules.jmreport.common.annotation.RequiresPermissions
 *  org.jeecg.modules.jmreport.config.JmReportBaseConfig
 *  org.jeecg.modules.jmreport.config.client.JmReportTokenClient
 *  org.jeecgframework.poi.excel.entity.ExportParams
 *  org.jeecgframework.poi.excel.view.JeecgEntityExcelView
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.beans.BeanUtils
 *  org.springframework.beans.factory.annotation.Autowired
 *  org.springframework.context.annotation.Lazy
 *  org.springframework.web.bind.annotation.DeleteMapping
 *  org.springframework.web.bind.annotation.GetMapping
 *  org.springframework.web.bind.annotation.PostMapping
 *  org.springframework.web.bind.annotation.RequestBody
 *  org.springframework.web.bind.annotation.RequestMapping
 *  org.springframework.web.bind.annotation.RequestMethod
 *  org.springframework.web.bind.annotation.RequestParam
 *  org.springframework.web.bind.annotation.RestController
 *  org.springframework.web.servlet.ModelAndView
 *  org.springframework.web.servlet.View
 */
package org.jeecg.modules.drag.b;

import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import jakarta.servlet.http.HttpServletRequest;
import java.text.MessageFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import lombok.Generated;
import org.apache.commons.lang3.StringUtils;
import org.jeecg.modules.drag.config.common.Result;
import org.jeecg.modules.drag.config.page.DragPage;
import org.jeecg.modules.drag.config.sign.SignatureValidation;
import org.jeecg.modules.drag.entity.OnlDragDatasetHead;
import org.jeecg.modules.drag.entity.OnlDragDatasetItem;
import org.jeecg.modules.drag.exception.OnlDragException;
import org.jeecg.modules.drag.service.IOnlDragDataSourceService;
import org.jeecg.modules.drag.service.IOnlDragDatasetHeadService;
import org.jeecg.modules.drag.service.IOnlDragDatasetItemService;
import org.jeecg.modules.drag.service.IOnlDragExternalService;
import org.jeecg.modules.drag.util.a;
import org.jeecg.modules.drag.util.f;
import org.jeecg.modules.drag.util.h;
import org.jeecg.modules.drag.util.k;
import org.jeecg.modules.drag.util.l;
import org.jeecg.modules.drag.vo.DragDictModel;
import org.jeecg.modules.drag.vo.DragLogDTO;
import org.jeecg.modules.drag.vo.DynamicDataSourceVo;
import org.jeecg.modules.drag.vo.OnlDragDatasetHeadPage;
import org.jeecg.modules.drag.vo.OnlDragDatasetVo;
import org.jeecg.modules.drag.vo.OnlDragLoginUserVo;
import org.jeecg.modules.jmreport.common.annotation.JimuNoLoginRequired;
import org.jeecg.modules.jmreport.common.annotation.RequiresPermissions;
import org.jeecg.modules.jmreport.config.JmReportBaseConfig;
import org.jeecg.modules.jmreport.config.client.JmReportTokenClient;
import org.jeecgframework.poi.excel.entity.ExportParams;
import org.jeecgframework.poi.excel.view.JeecgEntityExcelView;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.BeanUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.View;

@RestController(value="onlDragDatasetHeadController")
@RequestMapping(value={"/drag/onlDragDatasetHead"})
public class i {
    @Generated
    private static final Logger a = LoggerFactory.getLogger(i.class);
    @Autowired
    private final IOnlDragDatasetHeadService onlDragDatasetHeadService;
    @Autowired
    private final IOnlDragDatasetItemService onlDragDatasetItemService;
    @Autowired
    private IOnlDragDataSourceService onlDragDataSourceService;
    @Lazy
    @Autowired
    private IOnlDragExternalService onlDragExternalService;
    @Lazy
    @Autowired
    private JmReportTokenClient onlDragTokenClient;
    @Autowired
    @Lazy
    private f redisUtil;
    @Autowired
    private JmReportBaseConfig jmBaseConfig;

    @RequestMapping(value={"/list"}, method={RequestMethod.GET})
    public Result<?> a(OnlDragDatasetHead onlDragDatasetHead, @RequestParam(name="pageNo", defaultValue="1") Integer pageNo, @RequestParam(name="pageSize", defaultValue="10") Integer pageSize, HttpServletRequest req) {
        Result<DragPage<OnlDragDatasetHead>> result = new Result<DragPage<OnlDragDatasetHead>>();
        String username = this.onlDragTokenClient.getUsername(req);
        if ("created".equals(this.jmBaseConfig.getSaasMode())) {
            onlDragDatasetHead.setCreateBy(username);
        } else if ("tenant".equals(this.jmBaseConfig.getSaasMode())) {
            int tenantId = h.b(l.b(req));
            onlDragDatasetHead.setTenantId(tenantId);
        }
        if (h.d((Object)onlDragDatasetHead.getName())) {
            String name = onlDragDatasetHead.getName();
            onlDragDatasetHead.setName(org.jeecg.modules.drag.util.a.b(name));
        }
        DragPage<OnlDragDatasetHead> pageList = this.onlDragDatasetHeadService.pageList(onlDragDatasetHead, pageNo, pageSize);
        result.setResult(pageList);
        return result;
    }

    @PostMapping(value={"/add"})
    public Result<?> a(@RequestBody OnlDragDatasetHeadPage onlDragDatasetHeadPage, HttpServletRequest request) throws Exception {
        String username = this.onlDragTokenClient.getUsername(request);
        OnlDragDatasetHead onlDragDatasetHead = new OnlDragDatasetHead();
        Integer count = this.onlDragDatasetHeadService.count(onlDragDatasetHead);
        if (count >= 50000) {
            String encodedString = "5L+d5a2Y5aSx6LSl77yM5YWN6LS554mI5pyA5aSa5Yib5bu6ezB95p2h5pWw5o2u6ZuGIQ==";
            byte[] decodedBytes = Base64.getDecoder().decode(encodedString);
            String decodedString = new String(decodedBytes);
            String tipMsg = MessageFormat.format(decodedString, 50000);
            return Result.error(tipMsg);
        }
        String tenantId = l.b(request);
        if (h.d((Object)tenantId)) {
            onlDragDatasetHead.setTenantId(org.jeecg.modules.drag.util.a.a(tenantId, 0));
        }
        if (StringUtils.isNotBlank((CharSequence)username)) {
            onlDragDatasetHead.setCreateBy(username);
        }
        k.b(onlDragDatasetHead.getQuerySql());
        BeanUtils.copyProperties((Object)onlDragDatasetHeadPage, (Object)onlDragDatasetHead);
        return this.onlDragDatasetHeadService.saveDragDatasetHead(onlDragDatasetHead, onlDragDatasetHeadPage.getDatasetItemList(), onlDragDatasetHeadPage.getDatasetParamList());
    }

    @PostMapping(value={"/addGroup"})
    public Result<?> a(@RequestBody OnlDragDatasetHead onlDragDatasetHead, HttpServletRequest request) {
        String tenantId = l.b(request);
        if (h.d((Object)tenantId)) {
            onlDragDatasetHead.setTenantId(org.jeecg.modules.drag.util.a.a(tenantId, 0));
        }
        return this.onlDragDatasetHeadService.saveDataSetGroup(onlDragDatasetHead);
    }

    @PostMapping(value={"/updateGroup"})
    public Result<?> a(@RequestBody OnlDragDatasetHead onlDragDatasetHead) {
        return this.onlDragDatasetHeadService.updateDataSetGroup(onlDragDatasetHead);
    }

    @RequestMapping(value={"/edit"}, method={RequestMethod.PUT, RequestMethod.POST})
    public Result<?> b(@RequestBody OnlDragDatasetHeadPage onlDragDatasetHeadPage, HttpServletRequest request) throws Exception {
        OnlDragDatasetHead onlDragDatasetHead = new OnlDragDatasetHead();
        BeanUtils.copyProperties((Object)onlDragDatasetHeadPage, (Object)onlDragDatasetHead);
        k.b(onlDragDatasetHead.getQuerySql());
        String tenantId = l.b(request);
        if (h.d((Object)tenantId)) {
            onlDragDatasetHead.setTenantId(org.jeecg.modules.drag.util.a.a(tenantId, 0));
        }
        return this.onlDragDatasetHeadService.updateDragDatasetHead(onlDragDatasetHead, onlDragDatasetHeadPage.getDatasetItemList(), onlDragDatasetHeadPage.getDatasetParamList());
    }

    @RequestMapping(value={"/copyById"}, method={RequestMethod.PUT, RequestMethod.POST})
    public Result<?> c(@RequestBody OnlDragDatasetHeadPage onlDragDatasetHeadPage, HttpServletRequest req) throws Exception {
        Result result = new Result();
        String id = onlDragDatasetHeadPage.getId();
        OnlDragDatasetHead datasetHeadSource = this.onlDragDatasetHeadService.getById(id);
        if (h.c(datasetHeadSource)) {
            result.error500("\u672a\u627e\u5230\u5bf9\u5e94\u5b9e\u4f53");
        } else {
            int tenantId = h.b(l.b(req));
            String username = this.onlDragTokenClient.getUsername(req);
            if (h.d(tenantId)) {
                datasetHeadSource.setTenantId(tenantId);
            }
            if (h.d((Object)username)) {
                datasetHeadSource.setCreateBy(username);
            }
            result = this.onlDragDatasetHeadService.copyHead(datasetHeadSource);
        }
        return result;
    }

    @DeleteMapping(value={"/delDragDataSetHeadGroup"})
    public Result<?> a(@RequestParam(name="id", required=true) String id) {
        return this.onlDragDatasetHeadService.delDragDataSetHeadGroup(id);
    }

    @DeleteMapping(value={"/delete"})
    public Result<?> b(@RequestParam(name="id", required=true) String id) {
        return this.onlDragDatasetHeadService.delDragDataSetHead(id);
    }

    @GetMapping(value={"/queryById"})
    public Result<?> c(@RequestParam(name="id", required=true) String id) {
        OnlDragDatasetHead onlDragDatasetHead = this.onlDragDatasetHeadService.getById(id);
        return Result.OK(onlDragDatasetHead);
    }

    @GetMapping(value={"/getDbSetByCodeAndDb"})
    public Result<?> a(@RequestParam(name="code", required=true) String code, @RequestParam(name="dbSource", required=true) String dbSource) {
        OnlDragDatasetHead onlDragDatasetHead = this.onlDragDatasetHeadService.getDbSetByCodeAndDb(code, dbSource);
        if (h.d(onlDragDatasetHead)) {
            return Result.error("\u65e0\u6cd5\u5220\u9664\u6570\u636e\u8868,\u6b63\u5728\u88ab\u6570\u636e\u96c6\u4f7f\u7528");
        }
        return Result.OK();
    }

    @GetMapping(value={"/queryByDbId"})
    public Result<?> d(@RequestParam(name="dbId", required=true) String dbId) {
        List<OnlDragDatasetHead> list = this.onlDragDatasetHeadService.getByDbId(dbId);
        return Result.OK(list);
    }

    @RequestMapping(value={"/exportXls"})
    public ModelAndView a(HttpServletRequest request, OnlDragDatasetHead onlDragDatasetHead) {
        ArrayList<OnlDragDatasetHeadPage> pageList = new ArrayList<OnlDragDatasetHeadPage>();
        List<OnlDragDatasetHead> onlDragDatasetHeadList = this.onlDragDatasetHeadService.getlist(onlDragDatasetHead);
        for (OnlDragDatasetHead temp : onlDragDatasetHeadList) {
            OnlDragDatasetHeadPage vo = new OnlDragDatasetHeadPage();
            BeanUtils.copyProperties((Object)temp, (Object)vo);
            List<OnlDragDatasetItem> onlDragDatasetItemList = this.onlDragDatasetItemService.selectByMainId(temp.getId());
            vo.setDatasetItemList(onlDragDatasetItemList);
            pageList.add(vo);
        }
        ModelAndView mv = new ModelAndView((View)new JeecgEntityExcelView());
        mv.addObject("fileName", (Object)"\u6570\u636e\u96c6\u4e3b\u8868");
        mv.addObject("entity", OnlDragDatasetHeadPage.class);
        mv.addObject("params", (Object)new ExportParams("\u6570\u636e\u96c6\u4e3b\u8868\u6570\u636e", "\u5bfc\u51fa\u4eba", "\u6570\u636e\u96c6\u4e3b\u8868"));
        mv.addObject("data", pageList);
        return mv;
    }

    @GetMapping(value={"/queryAllById"})
    public Result<?> e(@RequestParam(name="id", required=true) String id) {
        OnlDragDatasetHeadPage onlDragDatasetHeadPage = this.onlDragDatasetHeadService.queryById(id);
        return Result.OK(onlDragDatasetHeadPage);
    }

    @Deprecated
    @PostMapping(value={"/getChartData"})
    public Result<?> d(@RequestBody OnlDragDatasetHeadPage onlDragDatasetHeadPage, HttpServletRequest request) {
        a.debug("============sql\u62d6\u62fd\u52a0\u8f7d\u8868\u6570\u636egetChartData==========");
        OnlDragDatasetHeadPage dataset = this.onlDragDatasetHeadService.queryById(onlDragDatasetHeadPage.getId());
        k.b(dataset.getQuerySql());
        DynamicDataSourceVo dbSource = this.onlDragDataSourceService.getDynamicDbSourceById(dataset.getDbSource());
        if (dbSource == null) {
            return Result.error("\u6570\u636e\u6e90\u4e0d\u5b58\u5728");
        }
        Map<String, Object> map = null;
        try {
            map = this.onlDragDatasetHeadService.getChartData(dbSource.getId(), dataset.getQuerySql(), dbSource.getDbType());
        }
        catch (Exception e) {
            DragLogDTO dto = new DragLogDTO();
            String key = String.format("drag:error:dbconn:%s", dbSource.getId());
            try {
                dto.setIp(org.jeecg.modules.drag.util.a.a(dbSource.getDbUrl()));
                dto.setRequestUrl(dbSource.getDbUrl());
                dto.setRequestParam(dataset.getQuerySql());
                dto.setUserid(dbSource.getId());
                dto.setUsername(dataset.getCreateBy());
                dto.setRequestType("drag");
                dto.setCostTime(Long.valueOf(h.a(this.redisUtil.b(key), 0)));
                dto.setLogContent(e.getMessage());
                dto.setLogType(2);
                dto.setOperateType(2);
                dto.setCreateTime(new Date());
                this.onlDragExternalService.addLog(dto);
            }
            catch (Exception exception) {
                a.error("\u62d6\u62fd\u6570\u636e\u6e90\u8fde\u63a5\u9519\u8bef\u65e5\u5fd7\u65b0\u589e" + exception.getMessage(), (Throwable)exception);
            }
            a.error(e.getMessage(), (Throwable)e);
            return Result.error(e.getMessage());
        }
        return Result.OK(map);
    }

    @SignatureValidation
    @PostMapping(value={"/queryFieldBySql"})
    @RequiresPermissions(value={"drag:analysis:sql"})
    public Result<?> a(@RequestBody JSONObject jsonObject) {
        a.debug("============\u62d6\u62fd\u89e3\u6790sql==========");
        String sql = jsonObject.getString("sql");
        String dbCode = jsonObject.getString("dbCode");
        Object paramArray = jsonObject.get((Object)"paramArray");
        DynamicDataSourceVo dbSource = this.onlDragDataSourceService.getDynamicDbSourceById(dbCode);
        if (dbSource == null) {
            return Result.error("\u6570\u636e\u6e90\u4e0d\u5b58\u5728");
        }
        try {
            Map<String, Object> map = this.onlDragDatasetHeadService.parseSql(sql, dbSource.getId(), paramArray);
            return Result.OK("\u89e3\u6790\u6210\u529f", map);
        }
        catch (Exception e) {
            if (e instanceof OnlDragException) {
                OnlDragException e1 = (OnlDragException)e;
                return Result.error(e1.getExceptionCode(), e1.getMessage());
            }
            return Result.error(e.getMessage());
        }
    }

    @SignatureValidation
    @PostMapping(value={"/queryFileFieldBySql"})
    @RequiresPermissions(value={"drag:analysis:sql"})
    public Result<?> a(@RequestBody OnlDragDatasetVo datasetVo) {
        try {
            Map<String, Object> map = this.onlDragDatasetHeadService.parseFileSql(datasetVo);
            return Result.OK("\u89e3\u6790\u6210\u529f", map);
        }
        catch (OnlDragException e) {
            return Result.error(e.getExceptionCode(), e.getMessage());
        }
        catch (Exception e) {
            return Result.error(e.getMessage());
        }
    }

    @PostMapping(value={"/queryFieldByApi"})
    public Result<?> a(@RequestBody JSONObject jsonObject, HttpServletRequest request) {
        String api = jsonObject.getString("api");
        String method = jsonObject.getString("method");
        Object paramArray = jsonObject.get((Object)"paramArray");
        String token = request.getParameter("token");
        if (h.c((Object)token)) {
            token = request.getHeader("X-Access-Token");
        }
        try {
            List<Map<String, Object>> paramList = this.onlDragDatasetHeadService.queryFieldByApi(api, method, paramArray, token);
            return Result.OK("API\u89e3\u6790\u6210\u529f", paramList);
        }
        catch (Exception e) {
            return Result.error(e.getMessage());
        }
    }

    @JimuNoLoginRequired
    @PostMapping(value={"/getAllChartData"})
    public Result<?> b(@RequestBody JSONObject jsonObject, HttpServletRequest request) {
        a.debug("============\u62d6\u62fd\u52a0\u8f7d\u6570\u636egetAllChartData==========");
        String id = jsonObject.getString("id");
        Object params = jsonObject.get((Object)"params");
        String token = request.getParameter("token");
        if (h.c((Object)token)) {
            token = request.getHeader("X-Access-Token");
        }
        OnlDragDatasetHeadPage dataset = this.onlDragDatasetHeadService.queryById(id);
        String dataType = dataset.getDataType();
        try {
            Map<String, Object> map;
            if ("sql".equals(dataType)) {
                map = this.onlDragDatasetHeadService.getSqlData(dataset, params, token);
            } else if ("singleFile".equals(dataType) || "FILES".equals(dataType)) {
                Object dataMappingObj = jsonObject.get((Object)"dataMapping");
                JSONArray dataMapping = null;
                if (h.d(dataMappingObj)) {
                    dataMapping = jsonObject.getJSONArray("dataMapping");
                }
                map = this.onlDragDatasetHeadService.getFileData(dataset, params, dataMapping, token);
            } else {
                map = "api".equals(dataType) ? this.onlDragDatasetHeadService.getApiData(dataset, params, token) : this.onlDragDatasetHeadService.getJsonData(dataset);
            }
            return Result.OK(map);
        }
        catch (OnlDragException e) {
            return Result.error(e.getMessage());
        }
    }

    @GetMapping(value={"/getAllGroup"})
    public Result<?> a(HttpServletRequest request) {
        String username = this.onlDragTokenClient.getUsername(request);
        OnlDragDatasetHead onlDragDatasetHead = new OnlDragDatasetHead();
        if ("created".equals(this.jmBaseConfig.getSaasMode())) {
            onlDragDatasetHead.setCreateBy(username);
        } else if ("tenant".equals(this.jmBaseConfig.getSaasMode())) {
            int tenantId = h.b(l.b(request));
            onlDragDatasetHead.setTenantId(tenantId);
        }
        List<OnlDragDatasetHead> list = this.onlDragDatasetHeadService.queryToplist(onlDragDatasetHead);
        return Result.OK(list);
    }

    @GetMapping(value={"/getDictByCodes"})
    public Result<?> f(@RequestParam(name="codes", required=true) String codes) {
        List<String> dictCodes = Arrays.stream(codes.split(",")).collect(Collectors.toList());
        Map<String, List<DragDictModel>> manyDictItems = this.onlDragDatasetHeadService.getManyDictItems(dictCodes);
        return Result.OK(manyDictItems);
    }

    @JimuNoLoginRequired
    @GetMapping(value={"/getMapDataByCode"})
    public Result<?> b(@RequestParam(name="code", required=true) String code, @RequestParam(name="name", required=false) String name) {
        Map<String, Object> mapData = this.onlDragDatasetHeadService.getMapDataByCode(code, name);
        return Result.OK(mapData);
    }

    @GetMapping(value={"/getLoginUser"})
    public Result<?> b(HttpServletRequest request) {
        String username = this.onlDragTokenClient.getUsername(request);
        if (StringUtils.isNotBlank((CharSequence)username)) {
            String[] roles = this.onlDragTokenClient.getRoles(request);
            HashMap<String, Object> map = new HashMap<String, Object>(3);
            map.put("username", username);
            map.put("roles", roles);
            return Result.OK(map);
        }
        return Result.error("");
    }

    @SignatureValidation
    @RequiresPermissions(value={"drag:design:getTotalData"})
    @PostMapping(value={"/getDataForDesign"})
    public Result<?> c(@RequestBody JSONObject jsonObject, HttpServletRequest request) {
        Map<String, Object> list;
        a.debug("============\u6839\u636e\u6761\u4ef6\u83b7\u53d6\u8868\u6570\u636egetDataForDesign==========");
        String tableName = jsonObject.getString("tableName");
        String compName = jsonObject.getString("compName");
        JSONObject condition = (JSONObject)JSONObject.toJSON((Object)jsonObject.get((Object)"condition"));
        JSONObject config = (JSONObject)JSONObject.toJSON((Object)jsonObject.get((Object)"config"));
        String token = this.onlDragTokenClient.getToken();
        Map userInfo = this.onlDragTokenClient.getUserInfo(token);
        OnlDragLoginUserVo onlDragLoginUserVo = new OnlDragLoginUserVo(userInfo);
        try {
            list = "JPivotTable".equals(compName) ? this.onlDragDatasetHeadService.getTableTotalData(tableName, compName, condition, config, onlDragLoginUserVo, false) : this.onlDragDatasetHeadService.getTotalData(tableName, compName, condition, config, onlDragLoginUserVo, false);
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            return Result.error("\u6570\u636e\u67e5\u8be2\u5931\u8d25:" + e.getMessage());
        }
        return Result.OK(list);
    }

    @JimuNoLoginRequired
    @SignatureValidation
    @PostMapping(value={"/getTotalData"})
    public Result<?> d(@RequestBody JSONObject jsonObject, HttpServletRequest request) {
        Map<String, Object> list;
        a.debug("============\u6839\u636e\u6761\u4ef6\u83b7\u53d6\u8868\u6570\u636egetTotalData==========");
        String tableName = jsonObject.getString("tableName");
        String compName = jsonObject.getString("compName");
        JSONObject condition = (JSONObject)JSONObject.toJSON((Object)jsonObject.get((Object)"condition"));
        JSONObject config = (JSONObject)JSONObject.toJSON((Object)jsonObject.get((Object)"config"));
        String token = this.onlDragTokenClient.getToken();
        Map userInfo = this.onlDragTokenClient.getUserInfo(token);
        OnlDragLoginUserVo onlDragLoginUserVo = new OnlDragLoginUserVo(userInfo);
        try {
            list = "JPivotTable".equals(compName) ? this.onlDragDatasetHeadService.getTableTotalData(tableName, compName, condition, config, onlDragLoginUserVo, false) : this.onlDragDatasetHeadService.getTotalData(tableName, compName, condition, config, onlDragLoginUserVo, false);
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            return Result.error("\u6570\u636e\u67e5\u8be2\u5931\u8d25:" + e.getMessage());
        }
        return Result.OK(list);
    }

    @JimuNoLoginRequired
    @PostMapping(value={"/getTotalDataByCompId"})
    public Result<?> e(@RequestBody JSONObject jsonObject, HttpServletRequest request) {
        String token = this.onlDragTokenClient.getToken();
        Map userInfo = this.onlDragTokenClient.getUserInfo(token);
        OnlDragLoginUserVo onlDragLoginUserVo = new OnlDragLoginUserVo(userInfo);
        try {
            String compId = jsonObject.getString("compId");
            if (h.c((Object)compId)) {
                return Result.error("\u7ec4\u4ef6\u6570\u636e\u5f02\u5e38compId:" + compId);
            }
            Map<String, Object> list = this.onlDragDatasetHeadService.getTotalDataByCompId(jsonObject, onlDragLoginUserVo);
            return Result.OK(list);
        }
        catch (Exception e) {
            a.error(e.getMessage(), (Throwable)e);
            return Result.error("\u6570\u636e\u67e5\u8be2\u5931\u8d25:" + e.getMessage());
        }
    }

    @PostMapping(value={"/getRawTableData"})
    public Result<?> f(@RequestBody JSONObject jsonObject, HttpServletRequest request) {
        a.debug("============TODO \u6839\u636e\u6761\u4ef6\u83b7\u53d6\u8868\u683c\u6570\u636egetDataByCondition==========");
        String tableName = jsonObject.getString("tableName");
        JSONObject config = jsonObject.getJSONObject("config");
        JSONArray condition = (JSONArray)JSONArray.toJSON((Object)jsonObject.get((Object)"condition"));
        Map<String, Object> list = this.onlDragDatasetHeadService.getRawTableData(tableName, config, condition);
        return Result.OK(list);
    }

    @Generated
    public i(IOnlDragDatasetHeadService onlDragDatasetHeadService, IOnlDragDatasetItemService onlDragDatasetItemService, IOnlDragDataSourceService onlDragDataSourceService, IOnlDragExternalService onlDragExternalService, JmReportTokenClient onlDragTokenClient, f redisUtil, JmReportBaseConfig jmBaseConfig) {
        this.onlDragDatasetHeadService = onlDragDatasetHeadService;
        this.onlDragDatasetItemService = onlDragDatasetItemService;
        this.onlDragDataSourceService = onlDragDataSourceService;
        this.onlDragExternalService = onlDragExternalService;
        this.onlDragTokenClient = onlDragTokenClient;
        this.redisUtil = redisUtil;
        this.jmBaseConfig = jmBaseConfig;
    }
}
