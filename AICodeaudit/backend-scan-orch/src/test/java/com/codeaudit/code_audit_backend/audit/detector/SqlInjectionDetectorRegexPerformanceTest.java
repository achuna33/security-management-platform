package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T6 通道超时根因回归：SqlInjectionDetector 的方法签名识别正则（旧 JAVA_METHOD_PATTERN
 * 含 (?s) + 字符类带空格/? 与外部 \s+ 二义）对大屏 JS 长逻辑语句灾难性回溯——
 * 实测 room.js（28KB，2KB 级语句）单文件单核回溯 7 分钟以上，导致 artifact-detector
 * 通道 600s 超时丢 findings。修复：possessive 量词 + 去 DOTALL + 超长语句帽。
 * 本测试用真实 room.js 全文兜底：任何回归都会在超时断言处暴露。
 */
class SqlInjectionDetectorRegexPerformanceTest {

    private static final String ROOM_JS =
            "jeecg-module-demo/src/main/resources/static/bigscreen/template1/js/room.js";

    @Test
    @Timeout(value = 20, unit = java.util.concurrent.TimeUnit.SECONDS)
    void realBigscreenJsCompletesQuickly() throws Exception {
        Path roomJs = Paths.get("/tmp/zscan69/src", ROOM_JS);
        org.junit.jupiter.api.Assumptions.assumeTrue(Files.exists(roomJs),
                "本地样例文件缺失时跳过（CI 环境无 jeecg 源码）");
        String code = new String(Files.readAllBytes(roomJs), "UTF-8");
        SqlInjectionDetector detector = new SqlInjectionDetector();
        long start = System.currentTimeMillis();
        List<VulnerabilityDTO> findings = detector.detect(code, "javascript", ROOM_JS);
        long elapsed = System.currentTimeMillis() - start;
        // 修复前该文件单次 detect 即超 7 分钟；修复后毫秒级。留 5s 上限（慢 CI 机）
        assertTrue(elapsed < 5000, "room.js 检测耗时 " + elapsed + "ms，正则回溯回归！");
    }

    @Test
    @Timeout(value = 10, unit = java.util.concurrent.TimeUnit.SECONDS)
    void syntheticLongStatementDoesNotBacktrack() {
        // 合成 2KB 级无换行长语句（旧正则的最坏形态），不依赖外部文件
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            sb.append("el.append('<div class=\"grid-item ' + i + ' ? ' + data[i].name + '.html\">')");
        }
        SqlInjectionDetector detector = new SqlInjectionDetector();
        long start = System.currentTimeMillis();
        detector.detect("var build = function () {\n" + sb + "\n};\n", "javascript", "synthetic.js");
        long elapsed = System.currentTimeMillis() - start;
        assertTrue(elapsed < 3000, "合成长语句耗时 " + elapsed + "ms，回溯回归！");
    }

    @Test
    void javaMethodRecognitionStillWorks() throws Exception {
        // 直接锁定方法签名识别行为（检出语义依赖更多上下文，另由集成验收覆盖）：
        // 修正则后 Java/JS 方法名识别与旧版一致（RegexCheck 新旧对照已验证）
        SqlInjectionDetector detector = new SqlInjectionDetector();
        java.lang.reflect.Method m = SqlInjectionDetector.class.getDeclaredMethod(
                "declaredMethodName", String.class, String.class, int.class);
        m.setAccessible(true);
        org.junit.jupiter.api.Assertions.assertEquals("findByName",
                m.invoke(detector, "public List<User> findByName(String name) {", "java", 1),
                "泛型返回类型的方法签名识别不回归");
        org.junit.jupiter.api.Assertions.assertEquals("simple",
                m.invoke(detector, "public void simple() {", "java", 1));
        org.junit.jupiter.api.Assertions.assertEquals("build",
                m.invoke(detector, "private static Map<String, Object> build(String a, int b) {", "java", 1),
                "多泛型参数方法识别");
        org.junit.jupiter.api.Assertions.assertEquals("render",
                m.invoke(detector, "function render(data) {", "javascript", 1),
                "JS function 声明识别");
        org.junit.jupiter.api.Assertions.assertEquals(null,
                m.invoke(detector, "if (user.name == 'x') {", "java", 1),
                "控制关键字不应识别为方法");
    }
}
