package com.codeaudit.code_audit_backend.audit.ai.skill;

import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 技能产物 CSV 渲染器（通用成文点）：把 chat 钩子脚本在 {@code data.export} 声明的结构
 * {@code {"filename":..., "sections":[{"title":...,"header":[...],"rows":[[...]]}]}}
 * 渲染为带 UTF-8 BOM 的 CSV 字节流。
 * <p>
 * 平台不理解导出内容的领域语义——任何技能的 export 块都能成文下载；
 * 分节标题/表头/数据行/转义规则在此唯一实现（技能只产出数据，平台负责成文）。
 */
public final class SkillExportCsvRenderer {

    private SkillExportCsvRenderer() {
    }

    /** 渲染完整 CSV：UTF-8 + BOM；每节 = 标题行 + 表头行 + 数据行；节间空行；RFC4180 转义。 */
    public static byte[] render(Map<String, Object> exportData) {
        if (exportData == null) {
            throw new IllegalArgumentException("exportData 为空");
        }
        StringBuilder csv = new StringBuilder();
        for (Object sectionObj : sectionsOf(exportData)) {
            if (!(sectionObj instanceof Map)) {
                continue;
            }
            Map<?, ?> section = (Map<?, ?>) sectionObj;
            if (csv.length() > 0) {
                csv.append('\n');
            }
            Object title = section.get("title");
            if (title != null && !String.valueOf(title).trim().isEmpty()) {
                csv.append(cell(String.valueOf(title))).append('\n');
            }
            Object header = section.get("header");
            if (header instanceof Collection) {
                csv.append(row((Collection<?>) header)).append('\n');
            }
            Object rows = section.get("rows");
            if (rows instanceof Collection) {
                for (Object rowObj : (Collection<?>) rows) {
                    if (rowObj instanceof Collection) {
                        csv.append(row((Collection<?>) rowObj)).append('\n');
                    } else if (rowObj != null) {
                        csv.append(cell(stringify(rowObj))).append('\n');
                    }
                }
            }
        }
        if (csv.length() == 0) {
            throw new IllegalArgumentException("export 块无有效 sections");
        }
        return ('\ufeff' + csv.toString()).getBytes(StandardCharsets.UTF_8);
    }

    /** 下载摘要（按钮展示/可用性判断）：{@code {filename, rows}}；rows 为全部节数据行合计。 */
    public static Map<String, Object> summarize(Map<String, Object> exportData) {
        Map<String, Object> summary = new LinkedHashMap<>();
        if (exportData == null) {
            return summary;
        }
        Object filename = exportData.get("filename");
        if (filename != null && !String.valueOf(filename).trim().isEmpty()) {
            summary.put("filename", String.valueOf(filename).trim());
        }
        int rows = 0;
        for (Object sectionObj : sectionsOf(exportData)) {
            if (sectionObj instanceof Map && ((Map<?, ?>) sectionObj).get("rows") instanceof Collection) {
                rows += ((Collection<?>) ((Map<?, ?>) sectionObj).get("rows")).size();
            }
        }
        summary.put("rows", rows);
        return summary;
    }

    /** 文件名清洗：仅保留 HTTP 头安全的 ASCII 子集（字母数字 . _ -），其余替换为 '_'；
     * 清洗后为空则返回 fallback。 */
    public static String sanitizeFilename(String raw, String fallback) {
        if (raw == null) {
            return fallback;
        }
        StringBuilder sb = new StringBuilder(raw.length());
        for (char c : raw.toCharArray()) {
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '.' || c == '_' || c == '-') {
                sb.append(c);
            } else {
                sb.append('_');
            }
        }
        String cleaned = sb.toString();
        // 仅剩分隔符（如 "///" → "___"）无辨识度，回退默认名
        boolean meaningful = cleaned.chars().anyMatch(Character::isLetterOrDigit);
        return meaningful ? cleaned : fallback;
    }

    private static List<?> sectionsOf(Map<String, Object> exportData) {
        Object sections = exportData.get("sections");
        return sections instanceof List ? (List<?>) sections : Collections.emptyList();
    }

    private static String row(Collection<?> cells) {
        StringBuilder sb = new StringBuilder();
        for (Object cellObj : cells) {
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(cell(stringify(cellObj)));
        }
        return sb.toString();
    }

    private static String cell(String value) {
        String v = value == null ? "" : value;
        if (v.indexOf('"') >= 0 || v.indexOf(',') >= 0 || v.indexOf('\n') >= 0 || v.indexOf('\r') >= 0) {
            return '"' + v.replace("\"", "\"\"") + '"';
        }
        return v;
    }

    private static String stringify(Object value) {
        if (value == null) {
            return "";
        }
        if (value instanceof Collection) {
            StringBuilder sb = new StringBuilder();
            for (Object item : (Collection<?>) value) {
                if (sb.length() > 0) {
                    sb.append("; ");
                }
                sb.append(item == null ? "" : String.valueOf(item));
            }
            return sb.toString();
        }
        return String.valueOf(value);
    }
}
