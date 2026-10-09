package com.codeaudit.code_audit_backend.audit.ai.skill;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 技能产物 CSV 渲染器（通用成文点）：分节/BOM/转义/摘要/文件名清洗。
 */
class SkillExportCsvRendererTest {

    private static Map<String, Object> section(String title, List<String> header, List<List<Object>> rows) {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("title", title);
        s.put("header", header);
        s.put("rows", rows);
        return s;
    }

    private static Map<String, Object> export(String filename, Map<String, Object>... sections) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("filename", filename);
        e.put("sections", new ArrayList<>(Arrays.asList(sections)));
        return e;
    }

    @Test
    void renderProducesBomSectionsAndBlankSeparators() {
        Map<String, Object> data = export("dep.csv",
                section("扫描概况", Arrays.asList("指标", "值"),
                        Arrays.asList(Arrays.asList("依赖总数", 5))),
                section("漏洞明细", Arrays.asList("严重度", "依赖"),
                        Arrays.asList(Arrays.asList("高危", "lodash"))));

        byte[] csv = SkillExportCsvRenderer.render(data);
        String text = new String(csv, StandardCharsets.UTF_8);
        assertTrue(text.charAt(0) == '\ufeff', "应带 UTF-8 BOM（\\ufeff）");
        String[] lines = text.substring(1).split("\n", -1);
        assertEquals("扫描概况", lines[0]);
        assertEquals("指标,值", lines[1]);
        assertEquals("依赖总数,5", lines[2]);
        assertEquals("", lines[3], "节间应空行分隔");
        assertEquals("漏洞明细", lines[4]);
        assertEquals("严重度,依赖", lines[5]);
        assertEquals("高危,lodash", lines[6]);
        assertEquals(8, lines.length, "每行以换行结尾（末元素为 EOF 空串）: " + Arrays.toString(lines));
        assertTrue(lines[7].isEmpty());
    }

    @Test
    void renderEscapesQuotesCommasAndNewlines() {
        Map<String, Object> data = export("x.csv",
                section("明细", Arrays.asList("简介"),
                        Arrays.asList(Arrays.asList("含,逗号", "含\"引号\"", "跨\n行"))));

        String text = new String(SkillExportCsvRenderer.render(data), StandardCharsets.UTF_8);
        assertTrue(text.contains("\"含,逗号\""));
        assertTrue(text.contains("\"含\"\"引号\"\"\""));
        assertTrue(text.contains("\"跨\n行\""), "换行单元格应整体加引号");
    }

    @Test
    void renderStringifiesCollectionsAndScalarRows() {
        List<List<Object>> rows = new ArrayList<>();
        rows.add(Arrays.<Object>asList(Arrays.asList("1.10.0", "1.11.0"), null));
        rows.add(java.util.Collections.singletonList((Object) "整行标量也应成行"));
        Map<String, Object> data = export("x.csv",
                section("明细", Arrays.asList("修复版本", "编号"), rows));

        String text = new String(SkillExportCsvRenderer.render(data), StandardCharsets.UTF_8);
        assertTrue(text.contains("1.10.0; 1.11.0,"), "集合单元格应 join 成分号+空格");
        assertTrue(text.contains("整行标量也应成行"), "标量行也应成行");
    }

    @Test
    void renderRejectsMissingSections() {
        assertThrows(IllegalArgumentException.class,
                () -> SkillExportCsvRenderer.render(new LinkedHashMap<>()));
        assertThrows(IllegalArgumentException.class,
                () -> SkillExportCsvRenderer.render(null));
    }

    @Test
    void summarizeCountsRowsAcrossSections() {
        Map<String, Object> data = export("dep.csv",
                section("概况", Arrays.asList("指标", "值"),
                        Arrays.asList(Arrays.asList("a", 1), Arrays.asList("b", 2), Arrays.asList("c", 3))),
                section("明细", Arrays.asList("严重度"),
                        Arrays.asList(Arrays.asList("高危"))));

        Map<String, Object> summary = SkillExportCsvRenderer.summarize(data);
        assertEquals("dep.csv", summary.get("filename"));
        assertEquals(4, ((Number) summary.get("rows")).intValue());
    }

    @Test
    void summarizeWithoutFilenameStillReportsRows() {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("sections", Arrays.asList(section(null, Arrays.asList("h"),
                Arrays.asList(Arrays.asList("r")))));
        Map<String, Object> summary = SkillExportCsvRenderer.summarize(data);
        assertTrue(!summary.containsKey("filename"));
        assertEquals(1, ((Number) summary.get("rows")).intValue());
    }

    @Test
    void sanitizeFilenameReplacesUnsafeChars() {
        assertEquals("dep_vuln.csv", SkillExportCsvRenderer.sanitizeFilename("dep/vuln.csv", "fallback.csv"));
        assertEquals("a_b_c", SkillExportCsvRenderer.sanitizeFilename("a\\b|c", "fallback.csv"));
        assertEquals("__.csv", SkillExportCsvRenderer.sanitizeFilename("漏洞.csv", "fallback.csv"));
        assertEquals("fallback.csv", SkillExportCsvRenderer.sanitizeFilename(null, "fallback.csv"));
        assertEquals("fallback.csv", SkillExportCsvRenderer.sanitizeFilename("///", "fallback.csv"));
        assertEquals("a-b_1.0.csv", SkillExportCsvRenderer.sanitizeFilename("a-b_1.0.csv", "fallback.csv"));
    }
}
