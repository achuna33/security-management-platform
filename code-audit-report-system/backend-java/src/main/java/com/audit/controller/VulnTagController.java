package com.audit.controller;

import com.audit.dto.VulnTagDto;
import com.audit.model.User;
import com.audit.service.VulnTagService;
import com.audit.util.SecurityUtils;
import com.audit.util.ActionPermissions;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/vuln-tags")
public class VulnTagController {

    @Autowired
    private VulnTagService vulnTagService;

    @GetMapping
    public ResponseEntity<List<VulnTagDto>> getAll() {
        return ResponseEntity.ok(vulnTagService.getAll());
    }

    @GetMapping("/enabled")
    public ResponseEntity<List<VulnTagDto>> getEnabled() {
        return ResponseEntity.ok(vulnTagService.getEnabled());
    }

    @PostMapping
    @PreAuthorize(ActionPermissions.CAN_MANAGE_VULN_TAGS)
    public ResponseEntity<VulnTagDto> create(@RequestBody VulnTagDto dto) {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(vulnTagService.create(dto, user));
    }

    @PutMapping("/{id}")
    @PreAuthorize(ActionPermissions.CAN_MANAGE_VULN_TAGS)
    public ResponseEntity<VulnTagDto> update(@PathVariable Long id, @RequestBody VulnTagDto dto) {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(vulnTagService.update(id, dto, user));
    }

    @DeleteMapping("/{id}")
    @PreAuthorize(ActionPermissions.CAN_MANAGE_VULN_TAGS)
    public ResponseEntity<Void> delete(@PathVariable Long id) {
        User user = SecurityUtils.getCurrentUser();
        vulnTagService.delete(id, user);
        return ResponseEntity.noContent().build();
    }
}
