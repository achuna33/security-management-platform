package com.codeaudit.code_audit_backend.analysis;

/**
 * G3+G5（2026-11-04 复核批量排查）：扫描源豁免策略——命中即不落漏洞单（证据也不落，
 * 与 NOT_REACHABLE evidence-only 不同：这两类是「源本身不该被扫描」，无留存价值）。
 *
 * <p>依据《docs/复核批量排查-2026-11-04.md》§3：
 * <ul>
 *   <li>G3 测试源码：nacos 项目 {@code address/src/test/java/.../SimpleHttpTestUtils} 的
 *       SSRF 命中进入 AI 复核——测试代码不进生产制品，属系统性误报源；</li>
 *   <li>G5 代码生成模板：jeecg {@code code-template-online/.../${entityName}Mapper.xml} 的
 *       {@code ${}} 是生成期占位符而非运行时输入，63 条 SQL 注入复核全为误报。</li>
 * </ul>
 *
 * <p>判定全部基于路径形态（保守：只认明确信号），命中可豁免的返回豁免原因，供落库层计数。
 */
public final class ScanSourceExemptionPolicy {

    private ScanSourceExemptionPolicy() {
    }

    /** 测试源码路径段（含分隔符防止误伤 testdata 类命名）。 */
    private static final String[] TEST_PATH_SEGMENTS = {
            "src/test/", "/src/test/", "src/it/", "/test/java/", "/test/javascript/",
            "/test/py/", "/__tests__/", "/testdata/"
    };

    /** 代码生成模板目录特征（jeecg code-template-online 等生成器产物目录）。 */
    private static final String[] TEMPLATE_PATH_MARKERS = {
            "code-template-online", "code-template/", "/codegen-templates/"
    };

    /**
     * 判定是否豁免。
     *
     * @return 豁免原因码（TEST_SOURCE / CODEGEN_TEMPLATE）；不豁免返回 null
     */
    public static String exemptionReason(String filePath, String fileName) {
        String path = filePath != null ? filePath.replace('\\', '/') : "";
        // 文件名优先（${entityName}Mapper.xml 的 file 字段可能是 FQN 也可能是裸文件名）
        String name = fileName != null ? fileName.trim() : "";
        if (name.contains("${") || name.contains("}Mapper.xml") || name.startsWith("[1-n]")) {
            return "CODEGEN_TEMPLATE";
        }
        String lower = path.toLowerCase(java.util.Locale.ROOT);
        for (String marker : TEMPLATE_PATH_MARKERS) {
            if (lower.contains(marker)) {
                return "CODEGEN_TEMPLATE";
            }
        }
        for (String segment : TEST_PATH_SEGMENTS) {
            if (lower.contains(segment)) {
                return "TEST_SOURCE";
            }
        }
        return null;
    }
}
