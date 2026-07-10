package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.service.SystemService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/systems")
public class SystemController {

    @Autowired
    private SystemService systemService;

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
