package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ScanConfigTemplateDTO;
import com.codeaudit.code_audit_backend.service.ScanConfigTemplateService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/scan-config-templates")
@RequiredArgsConstructor
public class ScanConfigTemplateController {

    private final ScanConfigTemplateService templateService;

    @GetMapping
    public ResponseEntity<List<ScanConfigTemplateDTO>> listTemplates() {
        return ResponseEntity.ok(templateService.listTemplates());
    }

    @GetMapping("/{id}")
    public ResponseEntity<ScanConfigTemplateDTO> getTemplate(@PathVariable Long id) {
        return ResponseEntity.ok(templateService.getTemplate(id));
    }

    @PostMapping
    public ResponseEntity<ScanConfigTemplateDTO> saveTemplate(@RequestBody ScanConfigTemplateDTO dto) {
        return ResponseEntity.ok(templateService.saveTemplate(dto));
    }

    @PutMapping("/{id}")
    public ResponseEntity<ScanConfigTemplateDTO> updateTemplate(
            @PathVariable Long id,
            @RequestBody ScanConfigTemplateDTO dto) {
        return ResponseEntity.ok(templateService.updateTemplate(id, dto));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteTemplate(@PathVariable Long id) {
        templateService.deleteTemplate(id);
        return ResponseEntity.noContent().build();
    }
}
