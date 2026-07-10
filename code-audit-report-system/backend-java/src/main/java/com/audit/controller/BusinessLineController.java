package com.audit.controller;

import com.audit.dto.BusinessLineDto;
import com.audit.dto.BusinessLineOptionDto;
import com.audit.model.User;
import com.audit.service.BusinessLineService;
import com.audit.util.SecurityUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/business-lines")
public class BusinessLineController {

    @Autowired
    private BusinessLineService businessLineService;

    @GetMapping
    public ResponseEntity<List<BusinessLineDto>> getAll() {
        return ResponseEntity.ok(businessLineService.getAll());
    }

    @GetMapping("/names")
    public ResponseEntity<List<String>> getEnabledNames() {
        return ResponseEntity.ok(businessLineService.getEnabledBusinessLineNames());
    }

    @GetMapping("/selectable")
    public ResponseEntity<List<BusinessLineOptionDto>> getSelectable() {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(businessLineService.getSelectableBusinessLines(user));
    }

    @PostMapping
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<BusinessLineDto> create(@RequestBody BusinessLineDto dto) {
        return ResponseEntity.ok(businessLineService.create(dto));
    }

    @PutMapping("/{id}")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<BusinessLineDto> update(@PathVariable Long id, @RequestBody BusinessLineDto dto) {
        return ResponseEntity.ok(businessLineService.update(id, dto));
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<Void> delete(@PathVariable Long id) {
        businessLineService.delete(id);
        return ResponseEntity.noContent().build();
    }
}
