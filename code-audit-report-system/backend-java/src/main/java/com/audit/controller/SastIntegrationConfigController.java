package com.audit.controller;

import com.audit.dto.SastIntegrationConfigDto;
import com.audit.service.SastIntegrationConfigService;
import com.audit.util.ActionPermissions;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/system/sast-integration-config")
@PreAuthorize(ActionPermissions.CAN_MANAGE_SAST_INTEGRATION_CONFIG)
public class SastIntegrationConfigController {

    @Autowired
    private SastIntegrationConfigService configService;

    @GetMapping
    public ResponseEntity<SastIntegrationConfigDto> getConfig() {
        return ResponseEntity.ok(configService.getConfig());
    }

    @PutMapping
    public ResponseEntity<SastIntegrationConfigDto> saveConfig(@RequestBody SastIntegrationConfigDto dto) {
        return ResponseEntity.ok(configService.saveConfig(dto));
    }
}
