package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.aimem.AiMemDocumentStore;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/analysis/ai-mem/documents")
@RequiredArgsConstructor
@Slf4j
public class AiMemDocumentController {

    private final AiMemDocumentStore aiMemDocumentStore;

    @GetMapping
    public ResponseEntity<Map<String, Object>> list() {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("success", true);
        body.put("documents", aiMemDocumentStore.list());
        return ResponseEntity.ok(body);
    }

    @GetMapping("/export")
    public ResponseEntity<byte[]> exportZip() {
        try {
            byte[] zip = aiMemDocumentStore.exportZip();
            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"ai-audit-engine-docs.zip\"")
                    .contentType(MediaType.parseMediaType("application/zip"))
                    .body(zip);
        } catch (Exception e) {
            log.warn("导出 AI 技能文档失败: {}", e.getMessage());
            return ResponseEntity.internalServerError().build();
        }
    }

    @GetMapping("/{id}")
    public ResponseEntity<Map<String, Object>> get(@PathVariable String id) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        try {
            body.put("success", true);
            body.put("document", aiMemDocumentStore.get(id));
            return ResponseEntity.ok(body);
        } catch (IllegalArgumentException e) {
            body.put("success", false);
            body.put("message", e.getMessage());
            return ResponseEntity.badRequest().body(body);
        }
    }

    @PutMapping("/{id}")
    public ResponseEntity<Map<String, Object>> save(@PathVariable String id,
                                                    @RequestBody Map<String, String> payload) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        try {
            String content = payload == null ? null : payload.get("content");
            body.put("success", true);
            body.put("document", aiMemDocumentStore.save(id, content));
            body.put("message", "已保存覆盖");
            return ResponseEntity.ok(body);
        } catch (IllegalArgumentException e) {
            body.put("success", false);
            body.put("message", e.getMessage());
            return ResponseEntity.badRequest().body(body);
        } catch (Exception e) {
            body.put("success", false);
            body.put("message", "保存失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(body);
        }
    }

    @PostMapping("/{id}/reset")
    public ResponseEntity<Map<String, Object>> reset(@PathVariable String id) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        try {
            body.put("success", true);
            body.put("document", aiMemDocumentStore.reset(id));
            body.put("message", "已还原内置文档");
            return ResponseEntity.ok(body);
        } catch (IllegalArgumentException e) {
            body.put("success", false);
            body.put("message", e.getMessage());
            return ResponseEntity.badRequest().body(body);
        } catch (Exception e) {
            body.put("success", false);
            body.put("message", "还原失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(body);
        }
    }

    @PostMapping("/import")
    public ResponseEntity<Map<String, Object>> importZip(
            @RequestParam("file") MultipartFile file,
            @RequestParam(required = false, defaultValue = "false") boolean force) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        try {
            int imported = aiMemDocumentStore.importZip(file, force);
            body.put("success", true);
            body.put("imported", Integer.valueOf(imported));
            body.put("message", "已导入 " + imported + " 个文档");
            return ResponseEntity.ok(body);
        } catch (IllegalArgumentException e) {
            body.put("success", false);
            body.put("message", e.getMessage());
            return ResponseEntity.badRequest().body(body);
        } catch (Exception e) {
            body.put("success", false);
            body.put("message", "导入失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(body);
        }
    }
}
