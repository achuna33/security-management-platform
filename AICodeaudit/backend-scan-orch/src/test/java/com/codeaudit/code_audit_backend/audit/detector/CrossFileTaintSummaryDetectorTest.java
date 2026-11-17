package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * L4 深化（2026-11 链横评）回归：跨文件污点摘要 + builder/Map.put/setter 跨行传播。
 * <p>
 * 资源为 mall 真实源文件（MinioController/AlipayServiceImpl/EsProductServiceImpl），
 * 断言三条历史断链形态全部检出：任意文件上传（builder 链原始文件名）、
 * SSRF（跨文件 Service 方法 execute）、ES 查询注入（跨文件 + lambda keyword）。
 */
class CrossFileTaintSummaryDetectorTest {

    private static final String PROBE_DIR = "src/test/resources/callgraph-probe";

    private String read(String name) throws IOException {
        Path path = Paths.get(PROBE_DIR, name);
        assertTrue(Files.exists(path), "缺少测试资源 " + path);
        return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
    }

    private static final String ALIPAY_CONTROLLER = ""
            + "import org.springframework.web.bind.annotation.*;\n"
            + "public class AlipayController {\n"
            + "    @RequestMapping(value = \"/query\", method = RequestMethod.GET)\n"
            + "    @ResponseBody\n"
            + "    public CommonResult<String> query(String outTradeNo, String tradeNo) {\n"
            + "        return alipayService.query(outTradeNo, tradeNo);\n"
            + "    }\n"
            + "}\n";

    private static final String ES_CONTROLLER = ""
            + "import org.springframework.web.bind.annotation.*;\n"
            + "public class EsProductController {\n"
            + "    @RequestMapping(value = \"/search/simple\", method = RequestMethod.GET)\n"
            + "    @ResponseBody\n"
            + "    public CommonResult search(@RequestParam(required = false) String keyword,\n"
            + "                                @RequestParam(required = false, defaultValue = \"0\") Integer pageNum,\n"
            + "                                @RequestParam(required = false, defaultValue = \"5\") Integer pageSize) {\n"
            + "        Page<EsProduct> page = esProductService.search(keyword, pageNum, pageSize);\n"
            + "        return CommonResult.success(page);\n"
            + "    }\n"
            + "}\n";

    @Test
    void minioUploadBuilderChainDetected() throws IOException {
        JavaDangerousApiDetector detector = new JavaDangerousApiDetector();
        List<VulnerabilityDTO> findings = detector.detect(
                read("MinioController.java"), "java", "MinioController.java");
        assertTrue(findings.stream().anyMatch(f -> "ARBITRARY_FILE_UPLOAD".equals(f.getType())
                        && "74".equals(f.getLine())),
                "builder 链原始文件名上传应命中 MinioController:74，实际=" + findings);
    }

    @Test
    void crossFileSummaryInjectsServiceParameterTaint() throws IOException {
        JavaDangerousApiDetector detector = new JavaDangerousApiDetector();
        Set<String> summary = new HashSet<String>();
        summary.addAll(detector.collectTaintedMethodNames(ALIPAY_CONTROLLER, "java", "AlipayController.java"));
        summary.addAll(detector.collectTaintedMethodNames(ES_CONTROLLER, "java", "EsProductController.java"));
        assertTrue(summary.contains("query"), "摘要应含 query（污点实参调用名）：" + summary);

        List<VulnerabilityDTO> alipay = detector.detect(
                read("AlipayServiceImpl.java"), "java", "AlipayServiceImpl.java", summary);
        assertTrue(alipay.stream().anyMatch(f -> "SSRF".equals(f.getType()) && "125".equals(f.getLine())),
                "跨文件摘要注入后 AlipayServiceImpl:125 execute 应命中 SSRF，实际=" + alipay);

        List<VulnerabilityDTO> es = detector.detect(
                read("EsProductServiceImpl.java"), "java", "EsProductServiceImpl.java", summary);
        assertTrue(es.stream().anyMatch(f -> "NOSQL_INJECTION".equals(f.getType()) && "152".equals(f.getLine())),
                "跨文件摘要注入后 EsProductServiceImpl:152 search 应命中 ES 注入，实际=" + es);
    }

    @Test
    void summaryDoesNotEchoExternalNames() {
        JavaDangerousApiDetector detector = new JavaDangerousApiDetector();
        Set<String> external = new HashSet<String>();
        external.add("alreadyKnown");
        Set<String> produced = detector.collectTaintedMethodNames(
                "public class C { public Object f(String s) { return g(s); } }", "java", "C.java");
        assertFalse(produced.contains("alreadyKnown"));
        assertEquals(0, produced.size(), "无污点实参的调用不应进入摘要：" + produced);
    }
}
