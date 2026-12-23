package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.service.UploadLimitResolver;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 当前生效的代码包大小上限（平台设置「上传限制」）。两处消费：上传页在选文件后即按它预检、省掉白传；
 * 设置页回显并据此限定可调范围。登录即可读——上限不是敏感信息，且所有上传入口都要求登录。
 */
@RestController
@RequestMapping("/api/system/upload-limit")
@RequiredArgsConstructor
public class UploadLimitController {

    private final UploadLimitResolver uploadLimitResolver;

    @GetMapping
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<Map<String, Object>> uploadLimit() {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("settingKey", UploadLimitResolver.SETTING_KEY);
        body.put("maxSizeMb", Integer.valueOf(uploadLimitResolver.maxSizeMb()));
        body.put("maxSizeBytes", Long.valueOf(uploadLimitResolver.maxBytes()));
        body.put("hardLimitMb", Integer.valueOf(uploadLimitResolver.hardLimitMb()));
        return ResponseEntity.ok(body);
    }
}
