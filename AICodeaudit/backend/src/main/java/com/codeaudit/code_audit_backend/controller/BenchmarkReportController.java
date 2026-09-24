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
        } catch (Exception e) {
            log.warn("基准报告读取失败: {}", e.getMessage());
            body.put("available", Boolean.FALSE);
            body.put("message", "报告读取失败：" + e.getMessage());
        }
        return ResponseEntity.ok(body);
    }
}
