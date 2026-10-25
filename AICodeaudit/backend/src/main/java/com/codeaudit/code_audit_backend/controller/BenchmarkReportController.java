package com.codeaudit.code_audit_backend.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * S8/TODO-076：基准报告只读端点——读取 outputs/benchmark/ 最新指标 JSON。
 * 无报告（harness 未跑）返回空摘要 + 提示信息——前端渲染空态不炸。
 */
@RestController
@RequestMapping("/api/ai-audit")
@Slf4j
public class BenchmarkReportController {

    private final ObjectMapper objectMapper;
    private final String benchmarkDir;

    public BenchmarkReportController(ObjectMapper objectMapper,
                                     @Value("${ai.audit.benchmark-dir:outputs/benchmark}") String benchmarkDir) {
        this.objectMapper = objectMapper;
        this.benchmarkDir = benchmarkDir;
    }

    /** 最新基准报告（双模式四组指标 + 召回增量 + 配置快照指纹）。 */
    @GetMapping("/benchmark/latest")
    public ResponseEntity<Map<String, Object>> latest() {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        try {
            Path dir = Paths.get(benchmarkDir);
            if (!Files.isDirectory(dir)) {
                // M0（TODO-162/A4）：运行时目录无报告时回退到入库的 LLM 双模式基准
                // （src/main/resources/benchmark/llm-latest.json，CI replay 口径产物）
                try (java.io.InputStream fallback = getClass().getClassLoader()
                        .getResourceAsStream("benchmark/llm-latest.json")) {
                    if (fallback != null) {
                        JsonNode report = objectMapper.readTree(fallback);
                        body.put("available", Boolean.TRUE);
                        body.put("fileName", "llm-latest.json (入库基准回退)");
                        body.put("report", report);
                        body.put("note", "运行时 harness 未跑——展示入库 M0 基准（LLM 双模式四指标）");
                        return ResponseEntity.ok(body);
                    }
                } catch (Exception ignored) {
                    // 回退失败走原空态
                }
                body.put("available", Boolean.FALSE);
                body.put("message", "基准目录不存在（harness 未跑）——启动后自动生成");
                return ResponseEntity.ok(body);
            }
            // 找最新的 .json 文件
            List<Path> jsonFiles = new ArrayList<Path>();
            try (java.util.stream.Stream<Path> stream = Files.list(dir)) {
                stream.filter(p -> p.toString().endsWith(".json")).forEach(jsonFiles::add);
            }
            if (jsonFiles.isEmpty()) {
                body.put("available", Boolean.FALSE);
                body.put("message", "暂无基准报告（harness 未跑）");
                return ResponseEntity.ok(body);
            }
            jsonFiles.sort(Comparator.comparing((Path p) -> p.toFile().lastModified()).reversed());
            Path latest = jsonFiles.get(0);
            JsonNode report = objectMapper.readTree(Files.readAllBytes(latest));
            body.put("available", Boolean.TRUE);
            body.put("fileName", latest.getFileName().toString());
            body.put("generatedAt", latest.toFile().lastModified());
            body.put("report", report);
            // TODO-162/A4：样本版本透传（harness 写入 manifest 哈希等——数字可追溯；
            // 缺失时如实为 null，前端显示 '--'）
            JsonNode sampleVersion = report.get("sampleVersion");
            if (sampleVersion != null && sampleVersion.isTextual()) {
                body.put("sampleVersion", sampleVersion.asText());
            }
            body.put("exportUrl", "/api/ai-audit/benchmark/latest/export");
            // TODO-160/A2 出口强制：基准报告必须携带覆盖口径声明——harness 写入的 scope
            // 优先（A4 基线落地后由 harness 产出），缺失时诚实标注 UNDECLARED（不宣称 COMPLETE）
            JsonNode scope = report.get("scope");
            if (scope != null && scope.isObject()) {
                body.put("scope", scope);
            } else {
                Map<String, Object> undeclared = new LinkedHashMap<String, Object>();
                undeclared.put("declared", Boolean.FALSE);
                undeclared.put("displayStatus", "UNDECLARED");
                undeclared.put("note", "基准报告未携带覆盖口径（A4 基线落地后由 harness 写入），指标口径以报告内说明为准");
                body.put("scope", undeclared);
            }
            // TODO-159/A1：按来源双口径（bySource）——harness 写入优先（A4 落地后产出
            // SAST/LLM 分组指标），缺失时诚实声明当前全部样本为规则引擎（SAST）口径、
            // LLM 口径未测——避免 SAST 与 LLM 精度/召回混算
            JsonNode bySource = report.get("bySource");
            if (bySource != null && bySource.isObject()) {
                body.put("bySource", bySource);
            } else {
                // TODO-162 §10 语言矩阵：harness 产出前按引擎形态如实分语言声明口径
                // （Java=OWASP 198 golden 门禁；Go=worker 真跑 golden；PHP=独立评测集已达标；
                //  Node=进程内兜底冒烟；C#=worker 型未建）——不宣称未测能力
                Map<String, Object> fallback = new LinkedHashMap<String, Object>();
                Map<String, Object> java = new LinkedHashMap<String, Object>();
                java.put("sampleScope", "OWASP 198 例图引擎口径（CI golden 门禁，见 baseline.json）");
                Map<String, Object> go = new LinkedHashMap<String, Object>();
                go.put("sampleScope", "worker 真跑 91 例（CI multi-lang 轨道 golden）");
                Map<String, Object> php = new LinkedHashMap<String, Object>();
                php.put("sampleScope", "独立评测集 eval/php-sast 210 例（已达标，CI strict 回归）");
                Map<String, Object> node = new LinkedHashMap<String, Object>();
                node.put("sampleScope", "进程内兜底冒烟（exec/eval 2 规则能力上限口径）");
                Map<String, Object> csharp = new LinkedHashMap<String, Object>();
                csharp.put("sampleScope", "未测（worker 型，归 testcontainers 轨道）");
                Map<String, Object> llm = new LinkedHashMap<String, Object>();
                llm.put("sampleScope", "未测");
                llm.put("note", "LLM 口径随 A4/TODO-162 record/replay 基线落地后由 harness 写入");
                fallback.put("SAST-Java", java);
                fallback.put("SAST-Go", go);
                fallback.put("SAST-PHP", php);
                fallback.put("SAST-Node", node);
                fallback.put("SAST-C#", csharp);
                fallback.put("LLM", llm);
                body.put("bySource", fallback);
            }
        } catch (Exception e) {
            log.warn("基准报告读取失败: {}", e.getMessage());
            body.put("available", Boolean.FALSE);
            body.put("message", "报告读取失败：" + e.getMessage());
        }
        return ResponseEntity.ok(body);
    }

    /**
     * TODO-162/A4：基准报告 JSON 导出（数字可追溯口径——对外材料只能引用报告页数字，
     * 导出文件与报告页同源同值）。无报告时 404。
     */
    @GetMapping("/benchmark/latest/export")
    public ResponseEntity<byte[]> exportLatest() {
        try {
            Path dir = Paths.get(benchmarkDir);
            if (!Files.isDirectory(dir)) {
                return ResponseEntity.notFound().build();
            }
            List<Path> jsonFiles = new ArrayList<Path>();
            try (java.util.stream.Stream<Path> stream = Files.list(dir)) {
                stream.filter(p -> p.toString().endsWith(".json")).forEach(jsonFiles::add);
            }
            if (jsonFiles.isEmpty()) {
                return ResponseEntity.notFound().build();
            }
            jsonFiles.sort(Comparator.comparing((Path p) -> p.toFile().lastModified()).reversed());
            Path latest = jsonFiles.get(0);
            byte[] bytes = Files.readAllBytes(latest);
            String downloadName = "benchmark-report-" + latest.getFileName().toString();
            return ResponseEntity.ok()
                    .header("Content-Disposition", "attachment; filename=\"" + downloadName + "\"")
                    .header("Content-Type", "application/json;charset=UTF-8")
                    .body(bytes);
        } catch (Exception e) {
            log.warn("基准报告导出失败: {}", e.getMessage());
            return ResponseEntity.notFound().build();
        }
    }
}
