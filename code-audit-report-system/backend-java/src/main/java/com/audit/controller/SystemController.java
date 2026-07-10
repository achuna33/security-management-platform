package com.audit.controller;

import com.audit.model.System;
import com.audit.model.User;
import com.audit.service.BusinessLineAccessService;
import com.audit.service.SystemOverviewService;
import com.audit.service.SystemService;
import com.audit.util.SecurityUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;

@RestController
@RequestMapping("/api/systems")
public class SystemController {
    private static final Logger logger = LoggerFactory.getLogger(SystemController.class);
    
    @Autowired
    private SystemService systemService;

    @Autowired
    private BusinessLineAccessService businessLineAccessService;

    @Autowired
    private SystemOverviewService systemOverviewService;

    @GetMapping("/business-lines/distinct")
    public ResponseEntity<List<String>> getDistinctBusinessLines() {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(businessLineAccessService.getDistinctBusinessLinesForUser(user));
    }
    
    @GetMapping
    public ResponseEntity<?> getAllSystems(
            @RequestParam(required = false, defaultValue = "false") boolean includeSummary) {
        User user = SecurityUtils.getCurrentUser();
        logger.info("Fetching accessible systems for user: {}, includeSummary={}", user.getUsername(), includeSummary);
        if (includeSummary) {
            return new ResponseEntity<>(systemOverviewService.getAllSystemsWithSummary(user), HttpStatus.OK);
        }
        List<System> systems = systemService.getAllSystems(user);
        logger.info("Fetched {} systems", systems.size());
        return new ResponseEntity<>(systems, HttpStatus.OK);
    }

    @GetMapping("/compare")
    public ResponseEntity<com.audit.dto.SystemCompareDto> compareSystems(
            @RequestParam List<Long> ids,
            @RequestParam(required = false) Integer year) {
        User user = SecurityUtils.getCurrentUser();
        logger.info("Comparing systems: {}", ids);
        return ResponseEntity.ok(systemOverviewService.compareSystems(ids, year, user));
    }

    @GetMapping("/{id}/overview")
    public ResponseEntity<com.audit.dto.SystemOverviewDto> getSystemOverview(
            @PathVariable("id") long id,
            @RequestParam(required = false) Integer year) {
        User user = SecurityUtils.getCurrentUser();
        logger.info("Fetching system overview for ID: {}", id);
        return ResponseEntity.ok(systemOverviewService.getOverview(id, year, user));
    }

    @GetMapping("/{id}/export-overview")
    public ResponseEntity<byte[]> exportSystemOverview(
            @PathVariable("id") long id,
            @RequestParam(required = false) Integer year) {
        User user = SecurityUtils.getCurrentUser();
        try {
            byte[] content = systemOverviewService.exportOverview(id, year, user);
            Optional<System> system = systemService.getAccessibleSystemById(id, user);
            String systemName = system.map(System::getSystemName).orElse("系统");
            String fileName = systemName + "安全态势总览.xlsx";
            String encoded = URLEncoder.encode(fileName, StandardCharsets.UTF_8.name()).replace("+", "%20");

            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
            headers.set(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename*=UTF-8''" + encoded);
            return new ResponseEntity<>(content, headers, HttpStatus.OK);
        } catch (Exception e) {
            logger.error("Failed to export system overview for id: {}", id, e);
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
    
    @GetMapping("/import/template")
    public ResponseEntity<byte[]> downloadImportTemplate() {
        try {
            byte[] xlsx = systemService.buildImportTemplate();
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.parseMediaType(
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"));
            headers.setContentDisposition(ContentDisposition.builder("attachment")
                    .filename("system_import_template.xlsx", StandardCharsets.UTF_8)
                    .build());
            return new ResponseEntity<>(xlsx, headers, HttpStatus.OK);
        } catch (Exception e) {
            logger.error("Failed to build system import template: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    @GetMapping("/{id}")
    public ResponseEntity<System> getSystemById(@PathVariable("id") long id) {
        logger.info("Fetching system by ID: {}", id);
        try {
            User user = SecurityUtils.getCurrentUser();
            Optional<System> system = systemService.getAccessibleSystemById(id, user);
            if (system.isPresent()) {
                return new ResponseEntity<>(system.get(), HttpStatus.OK);
            }
            return new ResponseEntity<>(HttpStatus.NOT_FOUND);
        } catch (Exception e) {
            logger.error("Error fetching system with ID: {}", id, e);
            throw e;
        }
    }
    
    @PostMapping
    public ResponseEntity<System> createSystem(@RequestBody System system) {
        logger.info("Creating system: {}", system.getSystemName());
        try {
            User user = SecurityUtils.getCurrentUser();
            System savedSystem = systemService.createSystem(system, user);
            return new ResponseEntity<>(savedSystem, HttpStatus.CREATED);
        } catch (Exception e) {
            logger.error("Failed to create system: {}", e.getMessage());
            throw e;
        }
    }
    
    @PutMapping("/{id}")
    public ResponseEntity<System> updateSystem(@PathVariable("id") long id, @RequestBody System system) {
        logger.info("Updating system with ID: {}", id);
        try {
            User user = SecurityUtils.getCurrentUser();
            System updatedSystem = systemService.updateSystem(id, system, user);
            return new ResponseEntity<>(updatedSystem, HttpStatus.OK);
        } catch (RuntimeException e) {
            logger.error("Failed to update system: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.NOT_FOUND);
        }
    }
    
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteSystem(@PathVariable("id") long id) {
        logger.info("Deleting system with ID: {}", id);
        User user = SecurityUtils.getCurrentUser();
        systemService.deleteSystem(id, user);
        return new ResponseEntity<>(HttpStatus.NO_CONTENT);
    }
    
    @PostMapping("/import")
    public ResponseEntity<String> importSystems(@RequestParam("file") MultipartFile file) {
        logger.info("Importing systems from file: {}", file.getOriginalFilename());
        try {
            User user = SecurityUtils.getCurrentUser();
            systemService.importSystems(file, user);
            return new ResponseEntity<>("Systems imported successfully", HttpStatus.OK);
        } catch (Exception e) {
            logger.error("Failed to import systems: {}", e.getMessage(), e);
            return new ResponseEntity<>("Failed to import systems: " + e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }
}
