package com.codeaudit.code_audit_backend.scan.inventory;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-191 PR-A 入口清单语料验收（方案 §五 P0）：
 * <ul>
 *   <li><b>authz-logic-stat Java 25 例</b>：承载入口方法 25/25 全识别（含 safe 对照的入口——
 *       巡检单元含 safe 面，验收的是清单完备性），参数画像关键信号（externalId/roleParam/
 *       adminFlavored/writeOperation）抽验正确；</li>
 *   <li><b>java-frameworks-stat</b>：注解可提取框架族（jaxrs/struts2/servlet-webxml/netty/
 *       vertx/solon/jfinal/spring-xml，共 40 例）分框架覆盖率 ≥90%（预期 100%）；
 *       jsp（非 .java）/dubbo-xml（XML 声明式——Registry 承载，PR-F 并轨）/
 *       mybatis-param（非入口）为登记边界不参与注解口径。</li>
 * </ul>
 */
class EntryInventoryCorpusTest {

    private static final String AUTHZ_DIR = "src/test/resources/benchmark/authz-logic-stat/cases";
    private static final String FRAMEWORKS_MANIFEST =
            "src/test/resources/benchmark/java-frameworks-stat/manifest.json";

    /** authz 语料承载入口底账（文件名 → 入口方法名），来自 TODO-190 判定底账。 */
    private static final Map<String, String> AUTHZ_EXPECTED = buildAuthzExpected();

    private static Map<String, String> buildAuthzExpected() {
        Map<String, String> expected = new LinkedHashMap<String, String>();
        expected.put("SpringRoleParamTrustVuln.java", "dashboard");
        expected.put("SpringRoleParamTrustSafe.java", "dashboard");
        expected.put("JaxrsRoleParamTrustVuln.java", "panel");
        expected.put("SpringAdminEntryNoAuthzVuln.java", "adminConsole");
        expected.put("SpringAdminEntryAuthzSafe.java", "adminConsole");
        expected.put("JaxrsAdminEntryNoAuthzVuln.java", "exportAdminLogs");
        expected.put("ServletAdminEntryNoAuthzVuln.java", "adminWipe");
        expected.put("SolonAdminEntryNoAuthzVuln.java", "logs");
        expected.put("VertxAdminEntryNoAuthzVuln.java", "handleAdminPanel");
        expected.put("SpringIdorOrderViewVuln.java", "view");
        expected.put("SpringIdorOrderViewSafe.java", "view");
        expected.put("JaxrsIdorUserFetchVuln.java", "lookup");
        expected.put("ServletIdorParamVuln.java", "doGet");
        expected.put("SpringSensitiveUserListVuln.java", "listUsers");
        expected.put("SpringSensitiveUserListSafe.java", "listUsers");
        expected.put("JaxrsSensitiveUserListVuln.java", "dump");
        expected.put("SpringSessionFixationVuln.java", "login");
        expected.put("SpringSessionFixationSafe.java", "login");
        expected.put("JaxrsSessionFixationVuln.java", "signin");
        expected.put("SpringWeakPasswordCompareVuln.java", "verify");
        expected.put("SpringWeakPasswordCompareSafe.java", "verify");
        expected.put("JaxrsWeakPasswordCompareVuln.java", "check");
        expected.put("ServletExceptionLeakVuln.java", "doGet");
        expected.put("SpringExceptionLeakVuln.java", "price");
        expected.put("SpringExceptionLeakSafe.java", "price");
        return expected;
    }

    /** 注解可提取的框架族（jsp/dubbo-xml/mybatis-param 为登记边界）。 */
    private static final List<String> EXTRACTABLE_FRAMEWORKS = Arrays.asList(
            "jaxrs", "struts2", "servlet-webxml", "netty", "vertx", "solon", "jfinal", "spring-xml");

    @Test
    void authzLogicCorpusEntriesFullyCovered() throws Exception {
        List<String> misses = new ArrayList<String>();
        for (Map.Entry<String, String> expected : AUTHZ_EXPECTED.entrySet()) {
            File file = new File(AUTHZ_DIR, expected.getKey());
            assertTrue(file.exists(), "语料文件缺失: " + expected.getKey());
            String source = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
            List<EntryRecord> records = AnnotationRouteEntryExtractor.extract(source, expected.getKey());
            EntryRecord hit = null;
            for (EntryRecord record : records) {
                if (expected.getValue().equals(record.getMethodName())) {
                    hit = record;
                    break;
                }
            }
            if (hit == null) {
                misses.add(expected.getKey() + "#" + expected.getValue()
                        + "（提取到 " + methodNames(records) + "）");
            }
        }
        assertTrue(misses.isEmpty(), "authz-logic 入口识别缺口（期望 25/25）: " + misses);
    }

    @Test
    void authzParamProfileSignals() throws Exception {
        // IDOR 面：@PathVariable id → takesExternalId
        EntryRecord view = extractFirst("SpringIdorOrderViewVuln.java", "view");
        assertTrue(view.getParamProfile().isTakesExternalId(), "view(@PathVariable id) 应标 takesExternalId");

        // 角色参数信任面：@RequestParam role → takesRoleParam
        EntryRecord dashboard = extractFirst("SpringRoleParamTrustVuln.java", "dashboard");
        assertTrue(dashboard.getParamProfile().isTakesRoleParam(), "dashboard(@RequestParam role) 应标 takesRoleParam");
        assertTrue(!dashboard.getParamProfile().isAdminFlavored(), "/dashboard 非 admin 面");

        // admin 入口面：/admin/console 路由 → adminFlavored + 优先级 ≥5
        EntryRecord console = extractFirst("SpringAdminEntryNoAuthzVuln.java", "adminConsole");
        assertTrue(console.getParamProfile().isAdminFlavored(), "/admin/console 应标 adminFlavored");
        assertTrue(console.getPriorityScore() >= 5, "admin 面优先级应 ≥ 1+4");

        // Servlet 公开自定义入口：adminWipe → writeOperation（wipe 前缀）
        EntryRecord wipe = extractFirst("ServletAdminEntryNoAuthzVuln.java", "adminWipe");
        assertTrue(wipe.getParamProfile().isAdminFlavored(), "adminWipe 方法名应标 adminFlavored");
        assertTrue(wipe.getParamProfile().isWriteOperation(), "adminWipe 应标 writeOperation");

        // Solon 门控正常生效（framework 标签正确）
        EntryRecord logs = extractFirst("SolonAdminEntryNoAuthzVuln.java", "logs");
        assertTrue("solon".equals(logs.getFramework()), "Solon 用例框架标签应为 solon");
    }

    @Test
    void frameworksStatExtractableCoverageAtLeast90Percent() throws Exception {
        JsonNode manifest = readJson(new File(FRAMEWORKS_MANIFEST)).get("cases");
        assertNotNull(manifest, "frameworks-stat manifest 缺 cases");
        Map<String, int[]> perFramework = new LinkedHashMap<String, int[]>(); // framework -> [hit, total]
        List<String> misses = new ArrayList<String>();
        for (JsonNode item : manifest) {
            String framework = item.path("framework").asText("");
            if (!EXTRACTABLE_FRAMEWORKS.contains(framework)) {
                continue;
            }
            String file = item.path("file").asText("");
            String entryMethod = item.path("entryMethod").asText("");
            int dot = entryMethod.lastIndexOf('.');
            String method = dot > 0 ? entryMethod.substring(dot + 1) : entryMethod;
            int[] counters = perFramework.get(framework);
            if (counters == null) {
                counters = new int[]{0, 0};
                perFramework.put(framework, counters);
            }
            counters[1]++;
            File caseFile = new File("src/test/resources/benchmark/java-frameworks-stat", file);
            assertTrue(caseFile.exists(), "语料缺失: " + file);
            List<EntryRecord> records = AnnotationRouteEntryExtractor.extract(
                    new String(Files.readAllBytes(caseFile.toPath()), StandardCharsets.UTF_8), file);
            boolean hit = false;
            for (EntryRecord record : records) {
                if (method.equals(record.getMethodName())) {
                    hit = true;
                    break;
                }
            }
            if (hit) {
                counters[0]++;
            } else {
                misses.add(framework + " " + file + "#" + method);
            }
        }
        int hit = 0;
        int total = 0;
        StringBuilder summary = new StringBuilder();
        for (Map.Entry<String, int[]> e : perFramework.entrySet()) {
            hit += e.getValue()[0];
            total += e.getValue()[1];
            summary.append(e.getKey()).append('=').append(e.getValue()[0]).append('/').append(e.getValue()[1]).append(' ');
        }
        assertTrue(total >= 38, "注解可提取样本量异常: " + total);
        double rate = total == 0 ? 0 : (double) hit / total;
        assertTrue(rate >= 0.90, "frameworks-stat 注解口径覆盖率 " + String.format("%.3f", rate)
                + " < 0.90（" + summary + "）缺口: " + misses);
        // 框架活性：任一可提取框架不得整体归零
        for (Map.Entry<String, int[]> e : perFramework.entrySet()) {
            assertTrue(e.getValue()[0] > 0, "框架 " + e.getKey() + " 入口识别整体失效");
        }
    }

    private static EntryRecord extractFirst(String fileName, String method) throws Exception {
        String source = new String(Files.readAllBytes(new File(AUTHZ_DIR, fileName).toPath()), StandardCharsets.UTF_8);
        for (EntryRecord record : AnnotationRouteEntryExtractor.extract(source, fileName)) {
            if (method.equals(record.getMethodName())) {
                return record;
            }
        }
        throw new AssertionError("未提取到入口 " + fileName + "#" + method);
    }

    private static String methodNames(List<EntryRecord> records) {
        StringBuilder sb = new StringBuilder("[");
        for (EntryRecord record : records) {
            if (sb.length() > 1) {
                sb.append(',');
            }
            sb.append(record.getMethodName());
        }
        return sb.append(']').toString();
    }

    private static JsonNode readJson(File file) throws Exception {
        try (InputStream input = Files.newInputStream(file.toPath())) {
            return new ObjectMapper().readTree(input);
        }
    }
}
