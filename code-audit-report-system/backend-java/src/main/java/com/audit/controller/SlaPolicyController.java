package com.audit.controller;

import com.audit.dto.SlaPolicyDto;
import com.audit.service.SlaPolicyService;
import com.audit.util.ActionPermissions;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/sla-policies")
@PreAuthorize(ActionPermissions.CAN_MANAGE_SLA_POLICIES)
public class SlaPolicyController {

    @Autowired
    private SlaPolicyService slaPolicyService;

    @GetMapping
    public ResponseEntity<List<SlaPolicyDto>> listPolicies() {
        return ResponseEntity.ok(slaPolicyService.getAllPolicies());
    }

    @PutMapping("/{id}")
    public ResponseEntity<SlaPolicyDto> updatePolicy(@PathVariable Long id, @RequestBody SlaPolicyDto dto) {
        return ResponseEntity.ok(slaPolicyService.updatePolicy(id, dto));
    }
}
