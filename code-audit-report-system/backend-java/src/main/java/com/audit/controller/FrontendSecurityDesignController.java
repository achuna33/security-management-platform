package com.audit.controller;

import com.audit.model.FrontendApplicationType;
import com.audit.model.FrontendSecurityDesign;
import com.audit.service.FrontendSecurityDesignService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import java.util.Arrays;
import java.util.List;

@Validated
@RestController
@RequestMapping("/api/frontend-security-designs")
public class FrontendSecurityDesignController {
    private final FrontendSecurityDesignService service;

    public FrontendSecurityDesignController(FrontendSecurityDesignService service) {
        this.service = service;
    }

    @GetMapping
    public ResponseEntity<List<FrontendSecurityDesign>> getAll() {
        return ResponseEntity.ok(service.findAll());
    }

    @GetMapping("/{id}")
    public ResponseEntity<FrontendSecurityDesign> getById(@PathVariable Long id) {
        return ResponseEntity.ok(service.findById(id));
    }

    @PostMapping
    public ResponseEntity<FrontendSecurityDesign> create(
            @Valid @RequestBody FrontendSecurityDesign design) {
        return new ResponseEntity<>(service.create(design), HttpStatus.CREATED);
    }

    @PutMapping("/{id}")
    public ResponseEntity<FrontendSecurityDesign> update(
            @PathVariable Long id,
            @Valid @RequestBody FrontendSecurityDesign design) {
        return ResponseEntity.ok(service.update(id, design));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable Long id) {
        service.delete(id);
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/application-type/{applicationType}")
    public ResponseEntity<List<FrontendSecurityDesign>> getByApplicationType(
            @PathVariable FrontendApplicationType applicationType) {
        return ResponseEntity.ok(service.findByApplicationType(applicationType));
    }

    @GetMapping("/application-types")
    public ResponseEntity<List<FrontendApplicationType>> getApplicationTypes() {
        return ResponseEntity.ok(Arrays.asList(FrontendApplicationType.values()));
    }
}
