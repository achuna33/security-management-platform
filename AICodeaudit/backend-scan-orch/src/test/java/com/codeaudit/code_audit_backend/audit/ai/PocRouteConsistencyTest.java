package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PoC-入口路由一致性校验回归（AVUL-SAST-00022004 整改）：
 * AI 产出的 poc_http_request 曾打幻觉接口（POST /api/resource/file/upload + scene 参数），
 * 而代码真实入口是 @PostMapping("/api/resource/file/avatar") + file 参数——
 * 提示词禁令无强制力，本校验器以入口清单权威路由做输出侧确定性比对。
 *
 * <p>口径：请求行解析失败/事实为空 → 不裁决（matches 恒 true）；
 * 路径变量段通配；多变体（Spring 类前缀 × 方法值 × 动词展开）任一命中即一致；
 * 事实动词未知（@RequestMapping 无 method 属性）跳过动词比对。</p>
 */
class PocRouteConsistencyTest {

    /** AVUL-SAST-00022004 真实形态：头像上传入口。 */
    private static final List<PocRouteConsistency.RouteFact> AVATAR_FACTS = Collections.singletonList(
            new PocRouteConsistency.RouteFact("POST", "/api/resource/file/avatar",
                    "src/main/java/com/acme/resource/FileStorageController.java", "avatar"));

    /** 00022004 的幻觉报文：URL 打不存在的 /upload、参数名 scene。 */
    private static final String HALLUCINATED_POC =
            "POST /api/resource/file/upload HTTP/1.1\n"
                    + "Host: {{host}}\n"
                    + "Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryPWN\n"
                    + "Content-Length: 272\n"
                    + "\n"
                    + "------WebKitFormBoundaryPWN\n"
                    + "Content-Disposition: form-data; name=\"scene\"\n"
                    + "\n"
                    + "../../../tmp/pwn\n"
                    + "------WebKitFormBoundaryPWN--";

    @Test
    void 幻觉路由_不一致() {
        PocRouteConsistency.RequestLine line = PocRouteConsistency.parseRequestLine(HALLUCINATED_POC);
        assertNotNull(line, "00022004 形态报文应能解析出请求行");
        assertEquals("POST", line.getMethod());
        assertEquals("/api/resource/file/upload", line.getPath());
        assertFalse(PocRouteConsistency.matches(line, AVATAR_FACTS),
                "打不存在的 /upload 应判不一致");
    }

    @Test
    void 真实路由_一致() {
        String poc = "POST /api/resource/file/avatar HTTP/1.1\n"
                + "Host: {{host}}\n"
                + "Content-Type: multipart/form-data; boundary=----X\n"
                + "\n"
                + "------X\n"
                + "Content-Disposition: form-data; name=\"file\"; filename=\"../../tmp/pwn\"\n"
                + "Content-Type: application/octet-stream\n"
                + "\n"
                + "pwn\n"
                + "------X--";
        assertTrue(PocRouteConsistency.matches(
                PocRouteConsistency.parseRequestLine(poc), AVATAR_FACTS));
    }

    @Test
    void 动词不符_不一致() {
        assertFalse(PocRouteConsistency.matches(
                PocRouteConsistency.parseRequestLine("GET /api/resource/file/avatar HTTP/1.1\nHost: h"),
                AVATAR_FACTS), "入口仅 POST，GET 应判不一致");
    }

    @Test
    void 事实动词未知_只比路径() {
        List<PocRouteConsistency.RouteFact> anyMethod = Collections.singletonList(
                new PocRouteConsistency.RouteFact(null, "/api/resource/file/avatar", "F.java", "avatar"));
        assertTrue(PocRouteConsistency.matches(
                PocRouteConsistency.parseRequestLine("PUT /api/resource/file/avatar HTTP/1.1\nHost: h"),
                anyMethod), "@RequestMapping 无 method 属性时不裁决动词");
    }

    @Test
    void 路径变量段通配() {
        List<PocRouteConsistency.RouteFact> facts = Collections.singletonList(
                new PocRouteConsistency.RouteFact("GET", "/api/user/{id}/orders/{orderId}", "U.java", "orders"));
        assertTrue(PocRouteConsistency.matches(
                PocRouteConsistency.parseRequestLine("GET /api/user/42/orders/99 HTTP/1.1\nHost: h"), facts));
        assertTrue(PocRouteConsistency.matches(
                PocRouteConsistency.parseRequestLine("GET /api/user/{id}/orders/99?x=1 HTTP/1.1\nHost: h"), facts),
                "查询串与路径变量字面应被归一");
        assertFalse(PocRouteConsistency.matches(
                PocRouteConsistency.parseRequestLine("GET /api/user/42/orders/99/extra HTTP/1.1\nHost: h"), facts),
                "段数不同应不一致");
    }

    @Test
    void Spring变体展开_任一命中即一致() {
        List<PocRouteConsistency.RouteFact> variants = new ArrayList<>(Arrays.asList(
                new PocRouteConsistency.RouteFact("GET", "/api/files", "F.java", "list"),
                new PocRouteConsistency.RouteFact("POST", "/api/files", "F.java", "list")));
        assertTrue(PocRouteConsistency.matches(
                PocRouteConsistency.parseRequestLine("POST /api/files HTTP/1.1\nHost: h"), variants));
        assertFalse(PocRouteConsistency.matches(
                PocRouteConsistency.parseRequestLine("DELETE /api/files HTTP/1.1\nHost: h"), variants));
    }

    @Test
    void 请求行不可解析_不裁决() {
        assertNull(PocRouteConsistency.parseRequestLine("curl -X POST http://target/api/x --data a=1"));
        assertNull(PocRouteConsistency.parseRequestLine(""));
        assertNull(PocRouteConsistency.parseRequestLine(null));
        assertTrue(PocRouteConsistency.matches(null, AVATAR_FACTS), "解析失败不拦截");
    }

    @Test
    void 事实为空_不裁决() {
        assertTrue(PocRouteConsistency.matches(
                PocRouteConsistency.parseRequestLine(HALLUCINATED_POC),
                Collections.<PocRouteConsistency.RouteFact>emptyList()),
                "无权威事实时不拦截（诚实面）");
    }

    @Test
    void absolute_form与尾斜杠归一() {
        assertTrue(PocRouteConsistency.matches(
                PocRouteConsistency.parseRequestLine(
                        "POST http://target.invalid/api/resource/file/avatar/ HTTP/1.1\nHost: h"),
                AVATAR_FACTS), "absolute-form 请求目标与尾斜杠应归一后命中");
    }

    @Test
    void 事实渲染_中性且含路由() {
        String prompt = PocRouteConsistency.renderFactsPrompt(AVATAR_FACTS);
        assertNotNull(prompt);
        assertTrue(prompt.contains("POST /api/resource/file/avatar"));
        assertTrue(prompt.contains("事实不裁决"), "注入段须自带事实不裁决声明");
        assertNull(PocRouteConsistency.renderFactsPrompt(Collections.<PocRouteConsistency.RouteFact>emptyList()));

        String repair = PocRouteConsistency.renderRouteRepairBlock(AVATAR_FACTS);
        assertNotNull(repair);
        assertTrue(repair.contains("/api/resource/file/avatar"));
        assertEquals("POST /api/resource/file/avatar（avatar）",
                PocRouteConsistency.describeRoutes(AVATAR_FACTS));
    }

    // ── 参数级一致性（AVUL-SAST-00022004 整改·参数也要符合代码内容）──

    /** 00022004 形态的 V2 完备参数事实：形参名 file。 */
    private static final List<PocRouteConsistency.RouteFact> AVATAR_FACTS_V2 = Collections.singletonList(
            new PocRouteConsistency.RouteFact("POST", "/api/resource/file/avatar",
                    "src/main/java/com/acme/resource/FileStorageController.java", "avatar",
                    new java.util.LinkedHashSet<String>(java.util.Arrays.asList("file")), true));

    @Test
    void 参数级_multipart字段名scene对不上file_判不符() {
        // 路径正确、参数却是幻觉 scene——路径级不拦，参数级必须拦
        String poc = "POST /api/resource/file/avatar HTTP/1.1\n"
                + "Host: {{host}}\n"
                + "Content-Type: multipart/form-data; boundary=----X\n"
                + "\n"
                + "------X\n"
                + "Content-Disposition: form-data; name=\"scene\"\n"
                + "\n"
                + "../../../tmp/pwn\n"
                + "------X--";
        PocRouteConsistency.RequestLine line = PocRouteConsistency.parseRequestLine(poc);
        assertNotNull(line);
        assertTrue(PocRouteConsistency.matches(line, AVATAR_FACTS_V2), "路径与动词正确");
        assertTrue(PocRouteConsistency.paramsMismatch(line, poc, AVATAR_FACTS_V2),
                "multipart 字段名 scene 与入口形参 file 完全不相交 → 参数不符");
        assertEquals(java.util.Arrays.asList("scene"),
                new java.util.ArrayList<String>(PocRouteConsistency.parseParamNames(poc)));
    }

    @Test
    void 参数级_正确字段名带冗余字段_不误拦() {
        // file 可绑定 + 多带 scene（服务端忽略冗余字段）→ 交集非空即过
        String poc = "POST /api/resource/file/avatar HTTP/1.1\n"
                + "Host: {{host}}\n"
                + "Content-Type: multipart/form-data; boundary=----X\n"
                + "\n"
                + "------X\n"
                + "Content-Disposition: form-data; name=\"file\"; filename=\"../../tmp/pwn\"\n"
                + "\n"
                + "pwn\n"
                + "------X\n"
                + "Content-Disposition: form-data; name=\"scene\"\n"
                + "\n"
                + "extra\n"
                + "------X--";
        PocRouteConsistency.RequestLine line = PocRouteConsistency.parseRequestLine(poc);
        assertNotNull(line);
        assertFalse(PocRouteConsistency.paramsMismatch(line, poc, AVATAR_FACTS_V2),
                "交集非空（file 可绑定）→ 冗余字段不误拦");
    }

    @Test
    void 参数级_查询串与JSON顶层键() {
        PocRouteConsistency.RequestLine get = PocRouteConsistency.parseRequestLine(
                "GET /api/resource/file/avatar?scene=1 HTTP/1.1\nHost: h\n");
        assertNotNull(get);
        assertTrue(PocRouteConsistency.paramsMismatch(get,
                "GET /api/resource/file/avatar?scene=1 HTTP/1.1\nHost: h\n", AVATAR_FACTS_V2),
                "查询参数 scene 与 file 不相交");

        String jsonPoc = "POST /api/resource/file/avatar HTTP/1.1\n"
                + "Host: h\nContent-Type: application/json\n\n"
                + "{\"scene\": \"../../pwn\", \"file\": {\"name\": \"x\"}}";
        PocRouteConsistency.RequestLine json = PocRouteConsistency.parseRequestLine(jsonPoc);
        assertNotNull(json);
        assertFalse(PocRouteConsistency.paramsMismatch(json, jsonPoc, AVATAR_FACTS_V2),
                "JSON 顶层键含 file → 交集非空（嵌套键 name 不算顶层键不干扰）");
        java.util.Set<String> keys = PocRouteConsistency.parseParamNames(jsonPoc);
        assertTrue(keys.contains("scene") && keys.contains("file") && !keys.contains("name"),
                "JSON 只取顶层键");
    }

    @Test
    void 参数级_事实不完备不裁决() {
        // 旧清单（4 参构造=无参数事实）与对象绑定入口（complete=false）都不拦参数；
        // 路径不符的报文由路由门管辖，paramsMismatch 同样不裁决
        PocRouteConsistency.RequestLine line = PocRouteConsistency.parseRequestLine(HALLUCINATED_POC);
        assertNotNull(line);
        assertFalse(PocRouteConsistency.paramsMismatch(line, HALLUCINATED_POC, AVATAR_FACTS),
                "V1 事实（无参数集）不裁决参数级");

        // 对象绑定入口（@RequestBody DTO）+ 路径正确 + 参数 scene：参数键不可枚举 → 不裁决
        List<PocRouteConsistency.RouteFact> objectBound = Collections.singletonList(
                new PocRouteConsistency.RouteFact("POST", "/api/resource/file/avatar",
                        "F.java", "avatar", new java.util.LinkedHashSet<String>(), false));
        String rightPathWrongParam = "POST /api/resource/file/avatar HTTP/1.1\nHost: h\n"
                + "Content-Type: multipart/form-data; boundary=----X\n\n"
                + "------X\nContent-Disposition: form-data; name=\"scene\"\n\nx\n------X--";
        PocRouteConsistency.RequestLine right = PocRouteConsistency.parseRequestLine(rightPathWrongParam);
        assertNotNull(right);
        assertTrue(PocRouteConsistency.matches(right, objectBound), "路径与动词正确");
        assertFalse(PocRouteConsistency.paramsMismatch(right, rightPathWrongParam, objectBound),
                "对象绑定入口参数键不可枚举，不裁决");
    }

    @Test
    void 参数级_别名形参POC用别名可过() {
        // 提取器 V2：@RequestParam("file") MultipartFile upload → accepted={upload, file}
        List<PocRouteConsistency.RouteFact> aliasFacts = Collections.singletonList(
                new PocRouteConsistency.RouteFact("POST", "/api/resource/file/avatar",
                        "F.java", "avatar",
                        new java.util.LinkedHashSet<String>(java.util.Arrays.asList("upload", "file")), true));
        String poc = "POST /api/resource/file/avatar HTTP/1.1\nHost: h\n"
                + "Content-Type: multipart/form-data; boundary=----X\n\n"
                + "------X\nContent-Disposition: form-data; name=\"file\"; filename=\"x\"\n\n\n------X--";
        PocRouteConsistency.RequestLine line = PocRouteConsistency.parseRequestLine(poc);
        assertNotNull(line);
        assertFalse(PocRouteConsistency.paramsMismatch(line, poc, aliasFacts),
                "POC 用注解别名 file（非形参名 upload）应可绑定");
    }

    @Test
    void 参数级_POC无参数不裁决_纠偏块含参数() {
        String noParams = "POST /api/resource/file/avatar HTTP/1.1\nHost: h\n\n";
        PocRouteConsistency.RequestLine line = PocRouteConsistency.parseRequestLine(noParams);
        assertNotNull(line);
        assertFalse(PocRouteConsistency.paramsMismatch(line, noParams, AVATAR_FACTS_V2),
                "POC 无可校验参数（载荷可能在别处）不裁决");

        String block = PocRouteConsistency.renderParamRepairBlock(line, AVATAR_FACTS_V2);
        assertNotNull(block);
        assertTrue(block.contains("file"), "纠偏块应列出入口参数");
        assertTrue(block.contains("形参"), "纠偏块应说明参数来源（形参名 ∪ 注解别名）");
        assertNull(PocRouteConsistency.renderParamRepairBlock(line, AVATAR_FACTS),
                "无可枚举参数事实不产出纠偏块");
    }
}
