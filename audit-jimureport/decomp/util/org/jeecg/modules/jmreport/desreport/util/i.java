/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  com.alibaba.fastjson.JSON
 *  com.alibaba.fastjson.JSONArray
 *  com.alibaba.fastjson.JSONObject
 *  jakarta.servlet.http.HttpServletRequest
 *  jakarta.servlet.http.HttpSession
 *  lombok.Generated
 *  org.apache.commons.compress.utils.IOUtils
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.core.env.Environment
 *  org.springframework.http.HttpHeaders
 *  org.springframework.http.ResponseEntity
 *  org.springframework.util.CollectionUtils
 */
package org.jeecg.modules.jmreport.desreport.util;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.awt.Image;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.Reader;
import java.lang.annotation.Annotation;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.net.InetAddress;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.UnknownHostException;
import java.sql.Blob;
import java.sql.Clob;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.text.DecimalFormat;
import java.text.SimpleDateFormat;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import javax.imageio.ImageIO;
import lombok.Generated;
import org.apache.commons.compress.utils.IOUtils;
import org.jeecg.modules.jmreport.api.data.IDataSetFactory;
import org.jeecg.modules.jmreport.common.constant.JmConst;
import org.jeecg.modules.jmreport.common.expetion.JimuReportException;
import org.jeecg.modules.jmreport.common.util.JimuSpringContextUtils;
import org.jeecg.modules.jmreport.common.util.OkConvertUtils;
import org.jeecg.modules.jmreport.common.util.SqlInjectionUtil;
import org.jeecg.modules.jmreport.common.util.e;
import org.jeecg.modules.jmreport.common.util.h;
import org.jeecg.modules.jmreport.common.vo.JmDictModel;
import org.jeecg.modules.jmreport.config.JmReportBaseConfig;
import org.jeecg.modules.jmreport.config.client.JmReportTokenClient;
import org.jeecg.modules.jmreport.config.oss.dto.Firewall;
import org.jeecg.modules.jmreport.desreport.entity.JmReportDb;
import org.jeecg.modules.jmreport.desreport.entity.JmReportDbField;
import org.jeecg.modules.jmreport.desreport.express.ExpressUtil;
import org.jeecg.modules.jmreport.desreport.model.JmPage;
import org.jeecg.modules.jmreport.desreport.render.utils.FreeMarkerUtils;
import org.jeecg.modules.jmreport.desreport.render.utils.RegexMatches;
import org.jeecg.modules.jmreport.desreport.util.FunctionAnalysisUtils;
import org.jeecg.modules.jmreport.desreport.util.f;
import org.jeecg.modules.jmreport.desreport.util.o;
import org.jeecg.modules.jmreport.desreport.util.r;
import org.jeecg.modules.jmreport.desreport.util.t;
import org.jeecg.modules.jmreport.dyndb.util.b;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.util.CollectionUtils;

public class i {
    @Generated
    private static final Logger f = LoggerFactory.getLogger(i.class);
    private static ConcurrentHashMap<String, Long> g = new ConcurrentHashMap();
    private static JmReportTokenClient h;
    private static JmReportBaseConfig i;
    private static a j;
    public static final String a = " where ";
    public static final String b = " and ";
    public static final String c = " or ";
    public static final String d = "0";
    public static Boolean e;

    public static boolean a(List list) {
        return list != null && list.size() > 0;
    }

    public static JSONObject a(JSONObject rowJson) {
        if (rowJson == null) {
            return null;
        }
        ArrayList<Integer> list = new ArrayList<Integer>();
        for (String row : rowJson.keySet()) {
            if (!OkConvertUtils.isNotEmpty(row) || "NaN".equals(row) || "len".equals(row) || "cells".equals(row)) continue;
            list.add(Integer.parseInt(row));
        }
        Collections.sort(list);
        JSONArray jsonArray = new JSONArray();
        JSONObject rowJsonObject = new JSONObject(true);
        for (Integer integer : list) {
            JSONObject jsonObject = rowJson.getJSONObject(String.valueOf(integer));
            jsonArray.add((Object)jsonObject);
            rowJsonObject.put(String.valueOf(integer), (Object)jsonObject);
            jsonObject = null;
        }
        return rowJsonObject;
    }

    public static List<Map<String, Object>> b(List<Map<String, Object>> list) {
        if (OkConvertUtils.isEmpty(list)) {
            return null;
        }
        ArrayList<Map<String, Object>> select = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> row : list) {
            if (row == null) continue;
            LinkedHashMap<String, Object> resultMap = new LinkedHashMap<String, Object>(5);
            Set<String> keySet = row.keySet();
            for (String key : keySet) {
                Object val = row.get(key);
                if (val instanceof Clob) {
                    val = org.jeecg.modules.jmreport.desreport.util.i.a((Clob)val);
                } else if (val instanceof byte[]) {
                    val = new String((byte[])val);
                } else if (val instanceof Blob) {
                    try {
                        if (val != null) {
                            Blob blobVal = (Blob)val;
                            val = new String(blobVal.getBytes(1L, (int)blobVal.length()), "UTF-8");
                        }
                    }
                    catch (Exception e) {
                        e.printStackTrace();
                    }
                } else if (val instanceof LocalDateTime) {
                    val = org.jeecg.modules.jmreport.desreport.util.i.a((LocalDateTime)val);
                } else if (val instanceof Timestamp) {
                    Timestamp timestamp = (Timestamp)val;
                    val = org.jeecg.modules.jmreport.desreport.util.i.a(timestamp.toLocalDateTime());
                }
                String newKey = key.toLowerCase();
                if (val != null && val.toString().matches("^[\\s\\S]*\\.0+$")) {
                    val = val.toString();
                }
                resultMap.put(newKey, val);
            }
            select.add(resultMap);
        }
        return select;
    }

    public static String a(Clob clob) {
        String clobStr = "";
        try {
            Reader inStream = clob.getCharacterStream();
            char[] c = new char[(int)clob.length()];
            inStream.read(c);
            clobStr = new String(c);
            inStream.close();
        }
        catch (IOException e) {
            e.printStackTrace();
        }
        catch (SQLException e) {
            e.printStackTrace();
        }
        return clobStr;
    }

    private static void a(String type, Object temp, String dataBase, StringBuffer sb, Map<String, Object> sqlParamsMap, String field, String dbParamType) {
        if (sqlParamsMap.containsKey(field)) {
            field = (String)field + org.jeecg.modules.jmreport.desreport.util.i.a(5);
        }
        org.jeecg.modules.jmreport.dyndb.query.a.b(sb, dataBase, type, dbParamType, (String)field);
        sqlParamsMap.put((String)field, temp);
    }

    public static boolean a(String dbCode, String dataBase, JmReportDbField item, JSONObject params, StringBuffer sb, Map<String, Object> sqlParamsMap, String dbParamType, boolean izExitEnd) {
        Object field = item.getFieldName();
        if ("FILES".equals(dataBase)) {
            field = OkConvertUtils.getString(item.getFieldNamePhysics(), (String)field);
        }
        String paramKey = dbCode + "__" + item.getFieldName();
        String type = item.getWidgetType();
        String condition = "";
        if (izExitEnd) {
            condition = " AND ";
        }
        if (JmConst.QUERY_MODE_RANGE.equals(item.getSearchMode())) {
            String temp;
            Object valueEnd;
            String temp2;
            Object valueBegin = params.get((Object)(paramKey + "_begin"));
            if (valueBegin != null && !"".equals(temp2 = valueBegin.toString())) {
                sb.append(condition + (String)field + ">=");
                org.jeecg.modules.jmreport.desreport.util.i.a(type, valueBegin, dataBase, sb, sqlParamsMap, (String)field, dbParamType);
                condition = " AND ";
                izExitEnd = true;
            }
            if ((valueEnd = params.get((Object)(paramKey + "_end"))) != null && !"".equals(temp = valueEnd.toString())) {
                sb.append(condition + (String)field + "<=");
                org.jeecg.modules.jmreport.desreport.util.i.a(type, valueEnd, dataBase, sb, sqlParamsMap, (String)field, dbParamType);
                izExitEnd = true;
            }
        } else {
            Object value = params.get((Object)paramKey);
            if (value != null) {
                String temp = value.toString();
                if (!"".equals(temp)) {
                    sb.append(condition);
                    if (org.jeecg.modules.jmreport.dyndb.util.b.b(dataBase) && type.toLowerCase().indexOf("date") >= 0) {
                        sb.append((String)field + "=");
                        if (sqlParamsMap.containsKey(field)) {
                            field = (String)field + org.jeecg.modules.jmreport.desreport.util.i.a(5);
                        }
                        org.jeecg.modules.jmreport.dyndb.query.a.b(sb, dataBase, type, dbParamType, (String)field);
                        sqlParamsMap.put((String)field, value);
                    } else if (org.jeecg.modules.jmreport.dyndb.util.b.d(dataBase) && type.toLowerCase().indexOf("date") >= 0) {
                        sb.append((String)field + "=");
                        if (sqlParamsMap.containsKey(field)) {
                            field = (String)field + org.jeecg.modules.jmreport.desreport.util.i.a(5);
                        }
                        org.jeecg.modules.jmreport.dyndb.query.a.b(sb, dataBase, type, dbParamType, (String)field);
                        sqlParamsMap.put((String)field, value);
                    } else {
                        boolean isString = !"number".equals(type);
                        String fieldCondition = org.jeecg.modules.jmreport.dyndb.query.a.a((String)field, "", value, isString, sqlParamsMap, dbParamType, dataBase);
                        sb.append(fieldCondition);
                    }
                }
                izExitEnd = true;
            }
        }
        return izExitEnd;
    }

    public static String a(String sql, Map<String, Object> systemParam) {
        if (sql == null || "".equals(sql)) {
            throw new JimuReportException("sql\u4e3a\u7a7a");
        }
        if (sql.endsWith(";")) {
            sql = sql.substring(0, sql.length() - 1);
        }
        SqlInjectionUtil.specialFilterContentForOnlineReport(sql);
        sql = org.jeecg.modules.jmreport.desreport.util.i.b(sql, systemParam);
        sql = org.jeecg.modules.jmreport.desreport.util.i.a(sql, "\\$");
        return sql;
    }

    public static String a(String sql, Map<String, Object> systemParam, JSONArray paramArray, Map<String, Object> sqlParamsMap, String dbParamType, Boolean izNoSql, String dbKey) {
        if (sql == null || "".equals(sql)) {
            throw new JimuReportException("sql\u4e3a\u7a7a");
        }
        if (sql.endsWith(";")) {
            sql = sql.substring(0, sql.length() - 1);
        }
        SqlInjectionUtil.specialFilterContentForOnlineReport(dbKey, sql);
        sql = org.jeecg.modules.jmreport.desreport.util.i.b(sql, systemParam);
        sql = org.jeecg.modules.jmreport.desreport.util.i.a(paramArray, sql, sqlParamsMap, dbParamType, izNoSql);
        sql = org.jeecg.modules.jmreport.desreport.util.i.a(sql, "\\$");
        return sql;
    }

    public static String a(String sql, String specialChar) {
        sql = sql.replaceAll("(?i) where ", a);
        sql = sql.replaceAll("(?i) and ", b);
        sql = sql.replaceAll("(?i) or ", c);
        sql = sql.replaceAll("\n", " ").replaceAll("\t", " ");
        String regex = "(,\\s*|\\s*(\\w|\\.)+\\s*[^, ]+ *\\S*)" + specialChar + "\\{\\w+\\}\\S*";
        Pattern p = Pattern.compile(regex);
        Matcher m = p.matcher(sql);
        while (m.find()) {
            String whereParam = m.group();
            f.debug("${}\u5339\u914d\u5e26\u53c2SQL\u7247\u6bb5 ==>" + whereParam);
            if (whereParam.indexOf(a) != -1) {
                String cloumn = whereParam.substring(0, whereParam.indexOf(a));
                sql = sql.replace(whereParam, cloumn + " where 1=1");
            } else if (whereParam.indexOf(b) != -1) {
                if ((whereParam = whereParam.substring(whereParam.indexOf("and"))).indexOf("(") != -1) {
                    whereParam = whereParam.substring(whereParam.indexOf("(") + 1);
                    sql = sql.replace(whereParam, " 1=1 ");
                } else {
                    sql = sql.replace(whereParam, "and 1=1");
                }
            } else if (whereParam.indexOf(c) != -1) {
                if ((whereParam = whereParam.substring(whereParam.indexOf("or"))).indexOf("(") != -1) {
                    whereParam = whereParam.substring(whereParam.indexOf("(") + 1);
                    sql = sql.replace(whereParam, " 1=1 ");
                } else {
                    sql = sql.replace(whereParam, "or 1=1");
                }
            } else if (whereParam.startsWith(",")) {
                sql = sql.replace(whereParam, " ,1 ");
            } else if (whereParam.toLowerCase().contains("concat(")) {
                sql = sql.replace(whereParam + ")", " 1=1 ");
            } else {
                String callProcedure = org.jeecg.modules.jmreport.desreport.util.i.f(sql);
                if (!sql.contains("case") && OkConvertUtils.isEmpty(callProcedure)) {
                    if (!whereParam.startsWith("(") && whereParam.endsWith(")")) {
                        whereParam = whereParam.substring(0, whereParam.length() - 1);
                    }
                    sql = sql.replace(whereParam, " 1=1 ");
                }
            }
            f.debug("${}\u66ff\u6362\u540e\u7ed3\u679c ==>" + sql);
        }
        sql = sql.replaceAll("(?i)\\(\\s*1=1\\s*(AND|OR)", "(");
        sql = sql.replaceAll("(?i)(AND|OR)\\s*1=1", "");
        return sql;
    }

    public static Map<String, Object> getSystemParam() {
        org.jeecg.modules.jmreport.desreport.util.i.b();
        Map<String, Object> result = h.getUserInformation(null);
        if (OkConvertUtils.isEmpty(result)) {
            result = new HashMap<String, Object>(4);
        }
        Date now = new Date();
        if (result.get("sysDate") == null) {
            result.put("sysDate", org.jeecg.modules.jmreport.common.util.e.b(now));
        }
        if (result.get("sysDateTime") == null) {
            result.put("sysDateTime", org.jeecg.modules.jmreport.common.util.e.a(now));
        }
        return result;
    }

    public static String b(String sql, Map<String, Object> systemParam) {
        if (systemParam != null) {
            Set<String> paramKey = org.jeecg.modules.jmreport.desreport.util.i.a(sql);
            if (null != paramKey && paramKey.size() > 0) {
                for (String key : paramKey) {
                    if (systemParam.get(key) != null) {
                        String temp = systemParam.get(key).toString();
                        sql = sql.replace("#{" + key + "}", temp);
                        continue;
                    }
                    sql = sql.replace("#{" + key + "}", "");
                }
            }
        } else {
            sql = org.jeecg.modules.jmreport.desreport.util.i.a(sql, "\\#");
        }
        return sql;
    }

    public static Set<String> a(String sql) {
        if (OkConvertUtils.isEmpty(sql)) {
            return null;
        }
        HashSet<String> params = new HashSet<String>();
        String regex = "\\#\\{\\w+\\}";
        Pattern p = Pattern.compile(regex);
        Matcher m = p.matcher(sql);
        while (m.find()) {
            String var = m.group();
            params.add(var.substring(var.indexOf("{") + 1, var.indexOf("}")));
        }
        return params;
    }

    public static List<String> b(String sql) {
        if (OkConvertUtils.isEmpty(sql)) {
            return null;
        }
        ArrayList<String> params = new ArrayList<String>();
        String regex = "\\$\\{\\w+\\}";
        Pattern p = Pattern.compile(regex);
        Matcher m = p.matcher(sql);
        while (m.find()) {
            String whereParam = m.group();
            params.add(whereParam.substring(whereParam.indexOf("{") + 1, whereParam.indexOf("}")));
        }
        return params;
    }

    public static String a(String url, Map<String, Object> systemParam, String apiBasePath) {
        HttpServletRequest request = JimuSpringContextUtils.getHttpServletRequest();
        String baseUrl = org.jeecg.modules.jmreport.desreport.util.i.a(request);
        try {
            if (OkConvertUtils.isNotEmpty(apiBasePath)) {
                baseUrl = apiBasePath;
                f.debug("\u81ea\u5b9a\u4e49API\u63a5\u53e3\u7684\u524d\u7f00 #{api_base_path} \u548c #{domainURL}\u7684\u503c = {}", (Object)baseUrl);
            } else {
                f.debug("\u83b7\u53d6API\u63a5\u53e3\u7684\u524d\u7f00 #{domainURL} \u7684\u503c = {}", (Object)baseUrl);
            }
        }
        catch (Exception exception) {
            // empty catch block
        }
        String regex = "\\{\\{\\s*domainURL\\s*\\}\\}";
        url = org.jeecg.modules.jmreport.desreport.util.i.a(url, regex, baseUrl);
        String regex_ = "#\\{\\s*domainURL\\s*\\}";
        url = org.jeecg.modules.jmreport.desreport.util.i.a(url, regex_, baseUrl);
        String regex2 = "#\\{\\s*sys_base_path\\s*\\}";
        url = org.jeecg.modules.jmreport.desreport.util.i.a(url, regex2, baseUrl);
        String regex3 = "#\\{\\s*api_base_path\\s*\\}";
        url = org.jeecg.modules.jmreport.desreport.util.i.a(url, regex3, apiBasePath);
        url = org.jeecg.modules.jmreport.desreport.util.i.b(url, systemParam);
        return url;
    }

    private static String a(String url, String regex, String replaceValue) {
        Pattern p = Pattern.compile(regex);
        Matcher m = p.matcher(url);
        if (m.find()) {
            url = url.replaceAll(regex, replaceValue);
        }
        return url;
    }

    public static String a(HttpServletRequest request) {
        if (null == request) {
            try {
                Environment env = JimuSpringContextUtils.getApplicationContext().getEnvironment();
                String port = env.getProperty("server.port");
                return "http://127.0.0.1:" + port + "/";
            }
            catch (Exception e2) {
                return "http://127.0.0.1:8085/";
            }
        }
        String xGatewayBasePath = request.getHeader("X_GATEWAY_BASE_PATH");
        if (OkConvertUtils.isNotEmpty(xGatewayBasePath)) {
            return xGatewayBasePath;
        }
        String scheme = request.getScheme();
        String serverName = request.getServerName();
        int serverPort = request.getServerPort();
        String contextPath = request.getContextPath();
        return scheme + "://" + serverName + ":" + serverPort + contextPath;
    }

    public static String b(String url, String token) {
        HttpHeaders httpHeaders = org.jeecg.modules.jmreport.desreport.util.i.a();
        if (httpHeaders == null) {
            httpHeaders = new HttpHeaders();
            if (OkConvertUtils.isEmpty(token) && h != null) {
                token = h.getToken();
            }
            httpHeaders.add("X-Access-Token", token);
            httpHeaders.add("token", token);
        }
        if (!httpHeaders.containsKey((Object)"token")) {
            org.jeecg.modules.jmreport.desreport.util.i.b(httpHeaders);
        }
        org.jeecg.modules.jmreport.desreport.util.i.a(httpHeaders);
        ResponseEntity<String> response = null;
        org.jeecg.modules.jmreport.desreport.util.i.c(url);
        org.jeecg.modules.jmreport.desreport.util.i.setHttpSession(httpHeaders);
        try {
            response = r.a(url, httpHeaders, String.class, new Object[0]);
        }
        catch (Exception e2) {
            f.error("GET \u8bf7\u6c42url=" + url + " , api\u8c03\u7528\u4e13\u7528 error: " + e2.getMessage());
            throw new JimuReportException("\u8c03\u7528API\u5931\u8d25\uff0c\u8bf7\u68c0\u67e5\u8bf7\u6c42\u5730\u5740\u6216\u67e5\u770b\u65e5\u5fd7");
        }
        return (String)response.getBody();
    }

    public static String a(String url, String token, Map<String, Object> body) {
        HttpHeaders httpHeaders = org.jeecg.modules.jmreport.desreport.util.i.a();
        if (httpHeaders == null) {
            httpHeaders = new HttpHeaders();
            if (OkConvertUtils.isEmpty(token) && h != null) {
                token = h.getToken();
            }
            httpHeaders.add("X-Access-Token", token);
            httpHeaders.add("token", token);
        }
        if (!httpHeaders.containsKey((Object)"token")) {
            org.jeecg.modules.jmreport.desreport.util.i.b(httpHeaders);
        }
        org.jeecg.modules.jmreport.desreport.util.i.a(httpHeaders);
        ResponseEntity<String> response = null;
        org.jeecg.modules.jmreport.desreport.util.i.c(url);
        org.jeecg.modules.jmreport.desreport.util.i.setHttpSession(httpHeaders);
        try {
            response = r.a(url, httpHeaders, body, String.class, new Object[0]);
        }
        catch (Exception e2) {
            f.error("POST\u8bf7\u6c42 URL=" + url + " , api\u8c03\u7528\u4e13\u7528 error: " + e2.getMessage());
            throw new JimuReportException("\u8c03\u7528API\u5931\u8d25\uff0c\u8bf7\u68c0\u67e5\u8bf7\u6c42\u5730\u5740\u6216\u67e5\u770b\u65e5\u5fd7");
        }
        return (String)response.getBody();
    }

    public static void c(String urlStr) {
        Firewall firewall;
        if (null == i) {
            i = JimuSpringContextUtils.getBean(JmReportBaseConfig.class);
        }
        if ((firewall = i.getFirewall()) == null || "dev".equals(firewall.getLowCodeMode())) {
            return;
        }
        List<String> apiDsIpWhite = firewall.getApiDsIpWhite();
        if (OkConvertUtils.isNotEmpty(apiDsIpWhite) && j == null) {
            j = new a(apiDsIpWhite);
        }
        try {
            InetAddress[] addresses;
            URL url = new URL(urlStr);
            String host = url.getHost();
            f.debug("\u57df\u540d\u6216IP\u5730\u5740: {}", (Object)host);
            for (InetAddress address : addresses = InetAddress.getAllByName(host)) {
                boolean allowed;
                boolean isPrivate;
                byte[] addressArr = address.getAddress();
                boolean bl = isPrivate = addressArr[0] == 127 || addressArr[0] == 10 || addressArr[0] == -84 && addressArr[1] >= 16 && addressArr[1] <= 31 || addressArr[0] == -64 && addressArr[1] == -88;
                if (!isPrivate) continue;
                boolean bl2 = allowed = null != j && j.a(address.getHostAddress());
                if (!allowed) {
                    throw new JimuReportException("\u5b89\u5168\u6a21\u5f0f\u4e0b,\u4e0d\u5141\u8bb8\u8c03\u7528\u767d\u540d\u5355\u5916\u7684\u5185\u7f51\u63a5\u53e3");
                }
                break;
            }
        }
        catch (MalformedURLException e2) {
            f.error("\u65e0\u6548\u7684URL: {}", (Object)urlStr, (Object)e2);
        }
        catch (UnknownHostException e3) {
            f.error("\u65e0\u6cd5\u89e3\u6790\u4e3b\u673a: {}", (Object)e3.getMessage(), (Object)e3);
        }
    }

    public static String a(String url, String token, JSONObject json) {
        HashMap<String, Object> body = new HashMap<String, Object>(5);
        if (json != null) {
            for (Map.Entry entry : json.entrySet()) {
                body.put((String)entry.getKey(), entry.getValue());
            }
        }
        return org.jeecg.modules.jmreport.desreport.util.i.a(url, token, body);
    }

    /*
     * WARNING - Removed try catching itself - possible behaviour change.
     */
    private static boolean a(InputStream inputStream) {
        if (inputStream == null) {
            return false;
        }
        BufferedImage img = null;
        try {
            img = ImageIO.read(inputStream);
            if (img == null || ((Image)img).getWidth(null) <= 0 || ((Image)img).getHeight(null) <= 0) {
                boolean bl = false;
                return bl;
            }
            boolean bl = true;
            return bl;
        }
        catch (Exception e2) {
            f.error(e2.getMessage(), (Throwable)e2);
            boolean bl = false;
            return bl;
        }
        finally {
            img = null;
        }
    }

    /*
     * WARNING - Removed try catching itself - possible behaviour change.
     */
    public static void a(String url, File file) {
        ByteArrayInputStream inputStream = null;
        OutputStream outputStream = null;
        ResponseEntity<byte[]> response = r.a(url, byte[].class);
        byte[] result = (byte[])response.getBody();
        int readLength = 1024;
        try {
            inputStream = new ByteArrayInputStream(result);
            ByteArrayOutputStream inCopy = new ByteArrayOutputStream();
            IOUtils.copy((InputStream)inputStream, (OutputStream)inCopy);
            if (!org.jeecg.modules.jmreport.desreport.util.i.a(new ByteArrayInputStream(inCopy.toByteArray()))) {
                throw new JimuReportException("\u56fe\u7247\u683c\u5f0f\u975e\u6cd5\uff0c\u5b58\u5728\u5b89\u5168\u6f0f\u6d1e\u98ce\u9669\uff01");
            }
            inputStream = new ByteArrayInputStream(inCopy.toByteArray());
            outputStream = new FileOutputStream(file);
            int len = 0;
            byte[] buf = new byte[readLength];
            while ((len = ((InputStream)inputStream).read(buf, 0, readLength)) != -1) {
                outputStream.write(buf, 0, len);
            }
            outputStream.flush();
        }
        catch (FileNotFoundException e2) {
            e2.printStackTrace();
        }
        catch (IOException e3) {
            e3.printStackTrace();
        }
        finally {
            if (inputStream != null) {
                try {
                    ((InputStream)inputStream).close();
                }
                catch (IOException e4) {
                    e4.printStackTrace();
                }
            }
            if (outputStream != null) {
                try {
                    outputStream.close();
                }
                catch (IOException e5) {
                    e5.printStackTrace();
                }
            }
        }
    }

    private static String q(String url) {
        if (url.indexOf("token") < 0) {
            return null;
        }
        int index = url.indexOf("?");
        if (index < 0) {
            return null;
        }
        String paramUrl = url.substring(index + 1);
        String[] arr = paramUrl.split("&");
        String tokenValue = null;
        for (String str : arr) {
            String[] temp = str.split("=");
            if (!temp[0].equals("token")) continue;
            tokenValue = temp[1];
            break;
        }
        return tokenValue;
    }

    public static Object c(String javaType, String javaValue) {
        if (OkConvertUtils.isNotEmpty(javaValue)) {
            Object obj = null;
            if ("java-class".equals(javaType)) {
                try {
                    obj = org.jeecg.modules.jmreport.desreport.util.i.d(javaValue).newInstance();
                }
                catch (InstantiationException e2) {
                    f.error(e2.getMessage(), (Throwable)e2);
                }
                catch (IllegalAccessException e3) {
                    f.error(e3.getMessage(), (Throwable)e3);
                }
            } else if ("spring-key".equals(javaType)) {
                obj = JimuSpringContextUtils.getBean(javaValue);
            }
            return obj;
        }
        return null;
    }

    public static Class d(String reference) {
        Class<?> myclass = null;
        try {
            myclass = Class.forName(reference);
        }
        catch (ClassNotFoundException e2) {
            e2.printStackTrace();
            throw new RuntimeException(reference + " not found!");
        }
        return myclass;
    }

    public static IDataSetFactory d(String javaType, String javaValue) {
        Object obj = org.jeecg.modules.jmreport.desreport.util.i.c(javaType, javaValue);
        if (obj != null && obj instanceof IDataSetFactory) {
            IDataSetFactory factory = (IDataSetFactory)obj;
            return factory;
        }
        return null;
    }

    public static List<Map<String, Object>> a(IDataSetFactory factory, Map<String, Object> param, Boolean isPage) {
        List<Map<String, Object>> dataList;
        if (isPage.booleanValue()) {
            JmPage jmPage = factory.createPageData(param);
            dataList = jmPage.getRecords();
        } else {
            dataList = factory.createData(param);
        }
        ArrayList fieldList = null;
        if (dataList != null && dataList.size() > 0) {
            fieldList = new ArrayList();
            Map<String, Object> map = dataList.get(0);
            int orderNum = 1;
            for (Map.Entry<String, Object> entry : map.entrySet()) {
                String key = entry.getKey();
                LinkedHashMap<String, Object> field = new LinkedHashMap<String, Object>();
                field.put("fieldName", key);
                field.put("fieldText", key);
                field.put("widgetType", "String");
                field.put("orderNum", orderNum++);
                fieldList.add(field);
            }
        }
        return fieldList;
    }

    public static Map<String, Object> b(JSONObject json) {
        HashMap<String, Object> map = new HashMap<String, Object>(5);
        for (Map.Entry entry : json.entrySet()) {
            map.put((String)entry.getKey(), entry.getValue());
        }
        return map;
    }

    public static HttpHeaders a() {
        HttpHeaders headers = null;
        org.jeecg.modules.jmreport.desreport.util.i.b();
        if (h != null) {
            headers = h.customApiHeader();
        }
        return headers;
    }

    private static void b() {
        if (h == null) {
            h = JimuSpringContextUtils.getBean(JmReportTokenClient.class);
        }
    }

    public static String e(String json) {
        String newJson = json.replaceAll("\\{\"", "{'").replaceAll("\":\"", "':'").replaceAll("\",\"", "','").replaceAll("\":", "':").replaceAll(",\"", ",'").replaceAll("\"\\}", "'}").replaceAll("\"", "").replaceAll(" ", "").replaceAll("'", "\"").replaceAll("\\\\", "");
        return newJson;
    }

    public static String a(String text, SimpleDateFormat format) {
        Matcher m = o.b.matcher(text);
        if (m.find()) {
            Date date = new Date(Long.valueOf(text));
            String dateText = format.format(date);
            return dateText;
        }
        return "";
    }

    public static String a(String text, Integer decimalPlaces) {
        DecimalFormat df = null;
        String fomart = "###,##0";
        String endFomart = org.jeecg.modules.jmreport.common.util.h.a(decimalPlaces, fomart, text);
        df = new DecimalFormat(endFomart);
        double number = 0.0;
        try {
            number = Double.parseDouble(text);
        }
        catch (Exception e2) {
            f.error(e2.getMessage(), (Throwable)e2);
            number = 0.0;
        }
        return df.format(number);
    }

    public static boolean a(int length, String sDate, String format) {
        int legalLen = length;
        if (sDate == null || sDate.length() != legalLen) {
            return false;
        }
        SimpleDateFormat formatter = new SimpleDateFormat(format);
        try {
            Date date = formatter.parse(sDate);
            return sDate.equals(formatter.format(date));
        }
        catch (Exception e2) {
            f.error(e2.getMessage(), (Throwable)e2);
            return false;
        }
    }

    public static String f(String sql) {
        if (null == sql || sql.isEmpty()) {
            return null;
        }
        String trimLowerSql = sql.toLowerCase().trim();
        if (trimLowerSql.startsWith("call")) {
            StringBuilder sqlBuilder = new StringBuilder(sql.length() + 10);
            sqlBuilder.append("{");
            sqlBuilder.append(sql.trim());
            sqlBuilder.append("}");
            return sqlBuilder.toString();
        }
        if (trimLowerSql.startsWith("exec")) {
            return sql;
        }
        return null;
    }

    public static String a(String text, Integer decimalPlaces, Boolean noHalfUp) {
        DecimalFormat df = null;
        String format = org.jeecg.modules.jmreport.common.util.h.a(decimalPlaces, "###,##0", text);
        df = new DecimalFormat(format);
        if (null != noHalfUp && noHalfUp.booleanValue()) {
            df.setRoundingMode(RoundingMode.DOWN);
        }
        double endNumber = 0.0;
        try {
            endNumber = Double.parseDouble(text);
        }
        catch (Exception e2) {
            f.error(e2.getMessage(), (Throwable)e2);
            endNumber = 0.0;
        }
        return df.format(endNumber);
    }

    public static String b(String value, Integer decimalPlaces) {
        String formart = org.jeecg.modules.jmreport.common.util.h.a(decimalPlaces, "###,##0", value);
        DecimalFormat df = new DecimalFormat(formart);
        BigDecimal bd = new BigDecimal(value);
        return df.format(bd) + "%";
    }

    public static String e(String type, String format) {
        if ("date".equals(type)) {
            if (format == null || "".equals(format)) {
                return "date";
            }
            if ("yyyy-mm-dd HH:mm:ss".equalsIgnoreCase(format)) {
                return "datetime";
            }
            if ("yyyy-mm-dd".equalsIgnoreCase(format)) {
                return "date";
            }
            if ("yyyy".equalsIgnoreCase(format)) {
                return "year";
            }
            if ("yyyy-mm".equalsIgnoreCase(format)) {
                return "month";
            }
            if ("MM".equals(format)) {
                return "month";
            }
            if ("dd".equals(format)) {
                return "date";
            }
            Matcher m = o.e.matcher(format);
            if (m.find()) {
                return "time";
            }
            return "datetime";
        }
        return type;
    }

    public static JSONObject g(String url) {
        JSONObject json = new JSONObject();
        if (url != null && url.indexOf("?") > 0) {
            String[] arr;
            String paramStr = url.substring(url.indexOf("?") + 1);
            for (String str : arr = paramStr.split("&")) {
                String[] paramAndValue = str.split("=");
                String value = "";
                if (paramAndValue.length == 2) {
                    value = paramAndValue[1];
                }
                json.put(paramAndValue[0], (Object)value);
            }
        }
        return json;
    }

    public static <T> String a(T object, Class<T> clazz, String tableName, Map<String, String> map) {
        ArrayList<String> insertFields = new ArrayList<String>();
        ArrayList<Object> insertValues = new ArrayList<Object>();
        if (map == null) {
            map = org.jeecg.modules.jmreport.desreport.util.i.a(clazz);
        }
        for (String methodName : map.keySet()) {
            try {
                String typeAndName = map.get(methodName);
                String[] arr = typeAndName.split("#");
                String type = arr[0];
                String name = arr[1];
                insertFields.add(name);
                Method method = clazz.getMethod(methodName, new Class[0]);
                Object obj = method.invoke(object, new Object[0]);
                if (obj == null) {
                    insertValues.add("null");
                    continue;
                }
                if ("".equals(obj.toString())) {
                    insertValues.add("''");
                    continue;
                }
                if ("date".equals(type)) {
                    Date realDate = (Date)obj;
                    String dateStr = ExpressUtil.getDatetimeFormat().format(realDate);
                    insertValues.add("'" + dateStr + "'");
                    continue;
                }
                if ("int".equals(type)) {
                    insertValues.add(obj.toString());
                    continue;
                }
                String valueStr = obj.toString().replaceAll("\\'", "\\'\\'");
                if (valueStr.startsWith("{") && valueStr.endsWith("}")) {
                    valueStr = org.jeecg.modules.jmreport.common.util.e.i(valueStr);
                }
                insertValues.add("'" + valueStr + "'");
            }
            catch (NoSuchMethodException e2) {
                e2.printStackTrace();
            }
            catch (IllegalAccessException e3) {
                e3.printStackTrace();
            }
            catch (InvocationTargetException e4) {
                e4.printStackTrace();
            }
        }
        String fieldSql = String.join((CharSequence)",", insertFields);
        String valueSql = String.join((CharSequence)",", insertValues);
        String sql = "insert into " + tableName + "(" + fieldSql + ") values (" + valueSql + ");\r\n";
        return sql;
    }

    public static Map<String, String> a(Class clazz) {
        Field[] fields = clazz.getDeclaredFields();
        HashMap<String, String> map = new HashMap<String, String>(5);
        for (Field f : fields) {
            if (!org.jeecg.modules.jmreport.desreport.util.i.a(f)) continue;
            String name = f.getName();
            String underlineName = OkConvertUtils.camelToUnderline(name);
            String getMethod = "get" + name.substring(0, 1).toUpperCase() + name.substring(1);
            String type = f.getType().toString().toLowerCase();
            if (type.indexOf("date") >= 0) {
                map.put(getMethod, "date#" + underlineName);
                continue;
            }
            if (type.indexOf("int") >= 0) {
                map.put(getMethod, "int#" + underlineName);
                continue;
            }
            map.put(getMethod, "string#" + underlineName);
        }
        return map;
    }

    public static <T> String a(List<T> list, Class<T> clazz, String tableName) {
        StringBuffer result = new StringBuffer();
        Map<String, String> map = org.jeecg.modules.jmreport.desreport.util.i.a(clazz);
        for (T t : list) {
            result.append(org.jeecg.modules.jmreport.desreport.util.i.a(t, clazz, tableName, map));
        }
        result.append("\r\n");
        return result.toString();
    }

    private static boolean a(Field f) {
        String fieldModifierString;
        Class<?> type = f.getType();
        String typeString = type.toString().toLowerCase();
        String list = "list";
        String map = "map";
        String fieldStatic = "static";
        if (typeString.indexOf(list) >= 0 || typeString.indexOf(map) >= 0) {
            return false;
        }
        Annotation[] annotations = f.getAnnotations();
        if (annotations != null) {
            for (Annotation a2 : annotations) {
                String annotationString = a2.toString().toLowerCase();
                if (annotationString.indexOf("transient") < 0) continue;
                return false;
            }
        }
        if ((fieldModifierString = Modifier.toString(f.getModifiers()).toLowerCase()).indexOf("transient") >= 0) {
            return false;
        }
        return fieldModifierString.indexOf(fieldStatic) < 0;
    }

    public static String a(JSONArray jsonArray, String dbSql, Map<String, Object> sqlParamsMap, String dbParamType, Boolean izNoSql) {
        HashMap<String, Object> map = new HashMap<String, Object>(5);
        String pattern = "\\$\\{(\\S+)\\}";
        Pattern r2 = Pattern.compile(pattern);
        Matcher m = r2.matcher(dbSql);
        while (m.find()) {
            String text = m.group().replace("${", "").replace("}", "");
            if (text.contains("DaoFormat") || org.jeecg.modules.jmreport.desreport.util.i.h(dbSql, m.group())) continue;
            map.put(text, m.group());
        }
        if (null != jsonArray && jsonArray.size() > 0) {
            for (int i2 = 0; i2 < jsonArray.size(); ++i2) {
                JSONObject param = jsonArray.getJSONObject(i2);
                Object paramName = param.get((Object)"paramName");
                Object paramValue = param.get((Object)"paramValue");
                map.put(String.valueOf(paramName), "");
                Object sqlParamName = "";
                Boolean izExitDaoFormat = t.a(OkConvertUtils.getString(paramName, ""), dbSql);
                if (OkConvertUtils.isNotEmpty(paramName) && OkConvertUtils.isNotEmpty(paramValue) && !izExitDaoFormat.booleanValue() && !izNoSql.booleanValue()) {
                    sqlParamName = String.valueOf(paramName);
                    if (sqlParamsMap.containsKey(sqlParamName)) {
                        sqlParamName = (String)sqlParamName + org.jeecg.modules.jmreport.desreport.util.i.a(5);
                    }
                    if ("jdbc".equals(dbParamType)) {
                        dbSql = dbSql.replaceAll("'\\$\\{\\s*" + paramName + "\\s*}'", ":" + (String)sqlParamName);
                        dbSql = dbSql.replaceAll("\\$\\{\\s*" + paramName + "\\s*}", ":" + (String)sqlParamName);
                    } else {
                        dbSql = dbSql.replaceAll("'\\$\\{\\s*" + paramName + "\\s*}'", ":sqlParamsMap." + (String)sqlParamName);
                        dbSql = dbSql.replaceAll("\\$\\{\\s*" + paramName + "\\s*}", ":sqlParamsMap." + (String)sqlParamName);
                    }
                }
                if (!OkConvertUtils.isNotEmpty(paramName)) continue;
                sqlParamName = String.valueOf(paramName);
                if (OkConvertUtils.isNotEmpty(paramValue)) {
                    String valueStr = ExpressUtil.a(String.valueOf(paramValue), null);
                    Object widgetType = param.get((Object)"widgetType");
                    if (null != widgetType && "number".equals(widgetType.toString())) {
                        Object numberValue = org.jeecg.modules.jmreport.desreport.util.i.o(valueStr);
                        sqlParamsMap.put((String)sqlParamName, numberValue);
                    } else {
                        sqlParamsMap.put((String)sqlParamName, valueStr);
                    }
                    if (!izExitDaoFormat.booleanValue() && !izNoSql.booleanValue()) continue;
                    map.put(String.valueOf(paramName), valueStr);
                    SqlInjectionUtil.specialFilterContentForOnlineReport(valueStr);
                    continue;
                }
                sqlParamsMap.put((String)sqlParamName, "");
                if (!izExitDaoFormat.booleanValue() && !izNoSql.booleanValue()) continue;
                map.put(String.valueOf(paramName), "");
            }
        }
        dbSql = FreeMarkerUtils.a(dbSql, map);
        return dbSql;
    }

    public static String f(String text, String exp) {
        if (text.startsWith("=")) {
            int start = text.indexOf("(") + 1;
            int end = text.lastIndexOf(")");
            String temp = text.substring(start, end);
            String[] array = temp.split(",");
            array = text.contains(":") ? temp.split(":") : temp.split(",");
            ArrayList<Object> ls = new ArrayList<Object>();
            for (String a2 : array) {
                if (OkConvertUtils.isEmpty(a2) || a2.matches(".*#([0-9A-Fa-f]{3}|[0-9A-Fa-f]{4}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8}).*")) {
                    ls.add(a2);
                    continue;
                }
                Pattern p = Pattern.compile("([A-Z]+)([0-9]+)");
                Matcher m = p.matcher(a2);
                if (m.find()) {
                    String charString = m.group(1);
                    String numString = m.group(2);
                    exp = String.format(exp, numString);
                    ls.add(charString + org.jeecg.modules.jmreport.desreport.util.i.i(numString, exp));
                    continue;
                }
                ls.add(a2);
            }
            String replaceTxt = "";
            replaceTxt = text.contains(":") ? String.join((CharSequence)":", ls) : String.join((CharSequence)",", ls);
            String result = text.substring(0, start) + replaceTxt + text.substring(end);
            return result;
        }
        return text;
    }

    public static String g(String text, String exp) {
        if (OkConvertUtils.isEmpty(text)) {
            return text;
        }
        if (OkConvertUtils.isEmpty(exp)) {
            return text;
        }
        exp = exp.replace("$", "\\$").replace("{", "\\{").replace("}", "\\}");
        if (RegexMatches.h(text)) {
            Pattern pattern = Pattern.compile("([A-Z]{1,2})([0-9]+)");
            Matcher matcher = pattern.matcher(text);
            StringBuffer updatedExpression = new StringBuffer();
            while (matcher.find()) {
                String coordinate = matcher.group();
                String letters = coordinate.replaceAll("\\d", "");
                String numbers = coordinate.replaceAll("\\D", "");
                String updatedNumber = String.format(exp, numbers);
                String updatedCoordinate = letters + updatedNumber;
                matcher.appendReplacement(updatedExpression, updatedCoordinate);
            }
            matcher.appendTail(updatedExpression);
            text = updatedExpression.toString();
        }
        return text;
    }

    private static String i(String num, String exp) {
        return exp;
    }

    public static String h(String jsonStr) {
        return jsonStr.replaceAll("\\\\", "");
    }

    public static String i(String apiUrl) {
        if (OkConvertUtils.isNotEmpty(apiUrl) && ((String)apiUrl).indexOf("?") > 0) {
            String substring = ((String)apiUrl).substring(((String)apiUrl).indexOf("?"), ((String)apiUrl).length());
            if (substring.indexOf("+") != -1) {
                substring = substring.replaceAll("\\+", "%2B");
            }
            if (substring.indexOf("#") != -1) {
                substring = substring.replaceAll("#", "%23");
            }
            if (substring.indexOf("&") != -1) {
                substring = substring.replaceAll("@", "%26");
            }
            String apiSub = ((String)apiUrl).substring(0, ((String)apiUrl).indexOf("?"));
            apiUrl = apiSub + substring;
        }
        return apiUrl;
    }

    public static String j(String url) {
        if (((String)url).indexOf("http") == -1) {
            HttpServletRequest request = JimuSpringContextUtils.getHttpServletRequest();
            String baseUrl = org.jeecg.modules.jmreport.desreport.util.i.a(request);
            url = baseUrl + (String)url;
        }
        return url;
    }

    public static String k(String bgcolor) {
        String pattern = "^[a-z0-9A-Z#]+$";
        boolean color = FunctionAnalysisUtils.a(pattern, (String)bgcolor);
        if (!color) {
            return "";
        }
        if (((String)bgcolor).contains("rgb")) {
            String[] split = ((String)(bgcolor = ((String)bgcolor).replace("rgb", "").replace("(", "").replace(")", ""))).split(",");
            if (split.length == 3) {
                return bgcolor;
            }
        } else {
            if (((String)bgcolor).contains("#")) {
                if (((String)bgcolor).length() == 4) {
                    bgcolor = ((String)bgcolor).replace("#", "");
                    Object str = "";
                    for (int i2 = 0; i2 < ((String)bgcolor).length(); ++i2) {
                        char c = ((String)bgcolor).charAt(i2);
                        str = (String)str + c + c;
                    }
                    bgcolor = "#" + (String)str;
                }
                if (((String)bgcolor).length() == 7) {
                    try {
                        int r2 = Integer.parseInt(((String)bgcolor).substring(1, 3), 16);
                        int g = Integer.parseInt(((String)bgcolor).substring(3, 5), 16);
                        int b2 = Integer.parseInt(((String)bgcolor).substring(5, 7), 16);
                        return r2 + "," + g + "," + b2;
                    }
                    catch (NumberFormatException e2) {
                        return "";
                    }
                }
                return "";
            }
            String rgbColor = org.jeecg.modules.jmreport.desreport.util.f.a((String)bgcolor);
            return rgbColor;
        }
        return "";
    }

    public static boolean b(HttpServletRequest request) {
        if (e.booleanValue()) {
            return true;
        }
        String ip = request.getRemoteAddr();
        String uri = request.getRequestURI();
        if (uri.contains("token=")) {
            uri = uri.substring(0, uri.indexOf("token="));
        }
        String key = uri;
        Long lastRequestTime = g.get(key);
        long now = System.currentTimeMillis();
        if (lastRequestTime != null && now - lastRequestTime < 1000L) {
            return false;
        }
        g.put(key, now);
        return true;
    }

    public static String l(String sql) {
        if (sql.endsWith(";")) {
            sql = sql.substring(0, sql.length() - 1);
        }
        return sql;
    }

    public static Map<String, JSONObject> a(JmReportDb jmReportDb, JSONObject paramJson) {
        HashMap<String, JSONObject> map = new HashMap<String, JSONObject>(5);
        JSONObject sharedQueryParams = OkConvertUtils.jsonDeepClone(paramJson);
        String dbCode = jmReportDb.getDbCode();
        JSONObject json = new JSONObject();
        for (String key : paramJson.keySet()) {
            String keyPrefix;
            if (key.startsWith(keyPrefix = dbCode + "__")) {
                String realKey = key.replace(keyPrefix, "");
                json.put(realKey, paramJson.get((Object)key));
                sharedQueryParams.remove((Object)key);
            }
            map.put(dbCode, json);
        }
        if (OkConvertUtils.isEmpty(paramJson)) {
            paramJson = new JSONObject();
            map.put(dbCode, paramJson);
        }
        map.put("shared_query_param", paramJson);
        return map;
    }

    public static String a(LocalDateTime value) {
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
        return formatter.format(value);
    }

    public static String a(int length) {
        char[] chr = new char[]{'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z'};
        StringBuilder builder = new StringBuilder();
        Random random = new Random();
        for (int i2 = 0; i2 < length; ++i2) {
            builder.append(chr[random.nextInt(26)]);
        }
        return builder.toString();
    }

    public static String a(String dbSql, List<JmReportDbField> jmReportDbFields) {
        f.debug("\u539f\u59cbSQL: \u672a\u6ce8\u5165order by \u4e4b\u524d\u7684sql " + (String)dbSql);
        String text = ((String)dbSql).toUpperCase();
        Pattern pattern = o.h;
        Matcher matcher = pattern.matcher(text);
        if (matcher.find()) {
            return dbSql;
        }
        if (CollectionUtils.isEmpty(jmReportDbFields)) {
            return dbSql;
        }
        List dbFields = jmReportDbFields.stream().filter(dbFiled -> dbFiled.getExtJson() != null && dbFiled.getExtJson().contains("order")).collect(Collectors.toList());
        if (null == dbFields || dbFields.size() == 0) {
            return dbSql;
        }
        StringBuilder descStr = new StringBuilder();
        StringBuilder ascStr = new StringBuilder();
        for (JmReportDbField dbField : dbFields) {
            JSONObject jsonObject;
            String extJson = dbField.getExtJson();
            if (!OkConvertUtils.isNotEmpty(extJson) || !(jsonObject = JSONObject.parseObject((String)extJson)).containsKey((Object)"order")) continue;
            String str = jsonObject.getString("order");
            if ("asc".equals(str)) {
                ascStr.append(dbField.getFieldName()).append(",");
                continue;
            }
            if (!"desc".equals(str)) continue;
            descStr.append(dbField.getFieldName()).append(",");
        }
        String desc = descStr.toString();
        String asc = ascStr.toString();
        if (OkConvertUtils.isNotEmpty(desc)) {
            dbSql = (String)dbSql + " ORDER BY " + descStr.substring(0, descStr.lastIndexOf(",")) + " DESC";
            if (OkConvertUtils.isNotEmpty(asc)) {
                dbSql = (String)dbSql + ", " + ascStr.substring(0, ascStr.lastIndexOf(",")) + " ASC";
            }
        } else if (OkConvertUtils.isNotEmpty(asc)) {
            dbSql = (String)dbSql + " ORDER BY " + ascStr.substring(0, ascStr.lastIndexOf(",")) + " ASC";
        }
        return dbSql;
    }

    public static Boolean m(String text) {
        if (null == text || "".equals(text)) {
            return false;
        }
        Pattern pattern = o.f;
        boolean isNumber = pattern.matcher(text).matches();
        if (isNumber) {
            return isNumber;
        }
        pattern = o.g;
        return pattern.matcher(text).matches();
    }

    public static String a(Map map) {
        return JSON.toJSONString((Object)map);
    }

    public static int n(String extJson) {
        JSONObject jsonObject;
        Object selectSearchPageSize;
        if (OkConvertUtils.isNotEmpty(extJson) && OkConvertUtils.isNotEmpty(selectSearchPageSize = (jsonObject = JSONObject.parseObject((String)extJson)).get((Object)"selectSearchPageSize"))) {
            return Integer.valueOf(selectSearchPageSize.toString());
        }
        return 10;
    }

    public static List<JmDictModel> c(List<Map<String, Object>> dataLs) {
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

    public static HttpHeaders a(HttpHeaders httpHeaders) {
        if (httpHeaders.containsKey((Object)"tenantId") || httpHeaders.containsKey((Object)"X-Tenant-Id")) {
            return httpHeaders;
        }
        String tenantId = "";
        if (h != null) {
            tenantId = h.getTenantId();
            httpHeaders.add("X-Tenant-Id", tenantId);
            httpHeaders.add("tenantId", tenantId);
        }
        return httpHeaders;
    }

    private static HttpHeaders b(HttpHeaders httpHeaders) {
        if (h != null) {
            String token = h.getToken();
            httpHeaders.add("X-Access-Token", token);
            httpHeaders.add("token", token);
        }
        return httpHeaders;
    }

    public static Object o(String value) {
        if (org.jeecg.modules.jmreport.desreport.util.i.m(value).booleanValue()) {
            BigDecimal bigDecimal = new BigDecimal(value);
            if (org.jeecg.modules.jmreport.desreport.util.i.p(value)) {
                return bigDecimal.intValue();
            }
            return bigDecimal.doubleValue();
        }
        return value;
    }

    public static boolean p(String str) {
        if (null == str || "".equals(str)) {
            return false;
        }
        Pattern pattern = Pattern.compile("^[-+]?[\\d]*$");
        return pattern.matcher(str).matches();
    }

    public static void setHttpSession(HttpHeaders httpHeaders) {
        HttpServletRequest request = JimuSpringContextUtils.getHttpServletRequest();
        if (null == request) {
            return;
        }
        HttpSession session = request.getSession();
        if (null != session && OkConvertUtils.isNotEmpty(session.getAttribute("loginFrom"))) {
            httpHeaders.add("jm_login_from", session.getAttribute("loginFrom").toString());
            Object context = session.getAttribute("SPRING_SECURITY_CONTEXT");
            httpHeaders.add("jm_spring_security_context", JSONObject.toJSONString((Object)context));
        }
    }

    public static boolean h(String sql, String target) {
        String escapedTarget = Pattern.quote(target);
        String regex = "(?s)<#if.*?>.*" + escapedTarget + ".*?</#if>";
        return Pattern.compile(regex).matcher(sql).find();
    }

    public static float[] a(String imgSize, float cellWidth, float cellHeight, byte[] codeToFile) {
        try {
            BufferedImage image = ImageIO.read(new ByteArrayInputStream(codeToFile));
            int height = image.getHeight();
            int width = image.getWidth();
            switch (imgSize) {
                case "0": {
                    return new float[]{cellWidth, cellHeight};
                }
                case "1": {
                    return org.jeecg.modules.jmreport.desreport.util.i.a(width, height, cellWidth, cellHeight);
                }
                case "2": {
                    return org.jeecg.modules.jmreport.desreport.util.i.a((float)width, (float)height, cellWidth, cellHeight);
                }
                case "3": {
                    return org.jeecg.modules.jmreport.desreport.util.i.b(width, height, cellWidth, cellHeight);
                }
                case "4": {
                    return org.jeecg.modules.jmreport.desreport.util.i.a(width, height, cellWidth, cellHeight);
                }
                case "5": {
                    return new float[]{cellWidth, cellHeight};
                }
            }
            return org.jeecg.modules.jmreport.desreport.util.i.a(width, height, cellWidth, cellHeight);
        }
        catch (IOException e2) {
            throw new RuntimeException(e2);
        }
    }

    private static float[] b(int width, int height, float cellWidth, float cellHeight) {
        float ratios = (float)width / (float)height;
        float dWidth = cellHeight * ratios;
        if (dWidth > cellWidth) {
            dWidth = cellWidth;
        }
        return new float[]{dWidth, cellHeight};
    }

    private static float[] a(float width, float height, float cellWidth, float cellHeight) {
        float ratio = height / width;
        float dHeight = cellWidth * ratio;
        if (dHeight > cellHeight) {
            dHeight = cellHeight;
        }
        return new float[]{cellWidth, dHeight};
    }

    public static float[] a(int width, int height, float cellWidth, float cellHeight) {
        float min = Math.min(cellWidth /= (float)width, cellHeight /= (float)height);
        return new float[]{(float)width * min, (float)height * min};
    }

    static {
        e = false;
        try {
            Class.forName("org.jeecg.config.JeecgBaseConfig");
            Class.forName("org.jeecg.modules.system.controller.LoginController");
            Class.forName("org.jeecg.common.modules.redis.listener.JeecgRedisListener");
            e = true;
        }
        catch (Exception exception) {
            // empty catch block
        }
        try {
            Class.forName("org.jeecg.common.api.vo.Result");
            Class.forName("org.jeecg.common.aspect.DictAspect");
            e = true;
        }
        catch (Exception exception) {
            // empty catch block
        }
    }

    static class a {
        private final Set<String> a = new HashSet<String>();
        private final Set<String> b = new HashSet<String>();

        public a(List<String> ipWhitelist) {
            for (String ip : ipWhitelist) {
                if (OkConvertUtils.isEmpty(ip)) continue;
                if (ip.contains("/")) {
                    this.b.add(ip);
                    continue;
                }
                this.a.add(ip);
            }
        }

        public boolean a(String ipAddress) {
            if (this.a.contains(ipAddress)) {
                return true;
            }
            for (String cidr : this.b) {
                if (!this.a(ipAddress, cidr)) continue;
                return true;
            }
            return false;
        }

        private boolean a(String ipAddress, String cidr) {
            int cidrAddr;
            int mask;
            String[] parts = cidr.split("/");
            String ip = parts[0];
            int prefixLength = Integer.parseInt(parts[1]);
            int ipAddr = this.b(ipAddress);
            return (ipAddr & (mask = -(1 << 32 - prefixLength))) == ((cidrAddr = this.b(ip)) & mask);
        }

        private int b(String ipAddress) {
            String[] parts = ipAddress.split("\\.");
            int ip = 0;
            for (String part : parts) {
                ip = ip << 8 | Integer.parseInt(part);
            }
            return ip;
        }
    }
}
