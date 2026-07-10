package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.SystemOverviewDto;
import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.service.SystemOverviewService;
import com.codeaudit.code_audit_backend.service.SystemService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/systems")
public class SystemController {

    @Autowired
    private SystemService systemService;

    @Autowired
    private SystemOverviewService systemOverviewService;

    /**
     * 获取所有系统
     * @return 系统列表
     */
    @GetMapping
    public ResponseEntity<List<System>> getAllSystems() {
        List<System> systems = systemService.getAllSystems();
        return ResponseEntity.ok(systems);
    }

    /**
     * 下载系统导入模板
     */
    @GetMapping("/import/template")
    public ResponseEntity<byte[]> downloadImportTemplate() {
        try {
            byte[] xlsx = systemService.buildImportTemplate();
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.parseMediaType(
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"));
            headers.setContentDisposition(ContentDisposition.builder("attachment")
                    .filename("系统导入文档.xlsx", StandardCharsets.UTF_8)
                    .build());
            return new ResponseEntity<>(xlsx, headers, HttpStatus.OK);
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    /**
     * 批量导入系统
     */
    @PostMapping("/import")
    public ResponseEntity<?> importSystems(@RequestParam("file") MultipartFile file) {
        if (file == null || file.isEmpty()) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(errorBody("请上传 Excel 文件"));
        }
        try {
            Map<String, Object> result = systemService.importSystems(file);
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(errorBody("导入失败: " + e.getMessage()));
        }
    }

    /**
     * 系统概览（代码审计态势：台账分布、项目版本、扫描记录）
     */
    @GetMapping("/{id}/overview")
    public ResponseEntity<?> getSystemOverview(
            @PathVariable Long id,
            @RequestParam(required = false) Integer year) {
        try {
            SystemOverviewDto overview = systemOverviewService.getOverview(id, year);
            return ResponseEntity.ok(overview);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorBody(e.getMessage()));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(errorBody("加载系统概览失败: " + e.getMessage()));
        }
    }

    /**
     * 根据ID获取系统
     * @param id 系统ID
     * @return 系统对象
     */
    @GetMapping("/{id}")
    public ResponseEntity<System> getSystemById(@PathVariable Long id) {
        System system = systemService.getSystemById(id);
        if (system != null) {
            return ResponseEntity.ok(system);
        } else {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(null);
        }
    }

    /**
     * 创建系统
     * @param system 系统对象
     * @return 创建的系统对象
     */
    @PostMapping
    public ResponseEntity<?> createSystem(@RequestBody System system) {
        try {
            System createdSystem = systemService.createSystem(system);
            return ResponseEntity.status(HttpStatus.CREATED).body(createdSystem);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(errorBody(e.getMessage()));
        }
    }

    /**
     * 更新系统
     * @param id 系统ID
     * @param system 系统对象
     * @return 更新后的系统对象
     */
    @PutMapping("/{id}")
    public ResponseEntity<?> updateSystem(@PathVariable Long id, @RequestBody System system) {
        try {
            System updatedSystem = systemService.updateSystem(id, system);
            if (updatedSystem != null) {
                return ResponseEntity.ok(updatedSystem);
            }
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorBody("系统不存在，ID: " + id));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(errorBody(e.getMessage()));
        }
    }

    /**
     * 删除系统
     * @param id 系统ID
     * @return 响应状态
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteSystem(@PathVariable Long id) {
        systemService.deleteSystem(id);
        return ResponseEntity.status(HttpStatus.NO_CONTENT).build();
    }

    private Map<String, Object> errorBody(String message) {
        Map<String, Object> body = new HashMap<>();
        body.put("error", message);
        return body;
    }
}
