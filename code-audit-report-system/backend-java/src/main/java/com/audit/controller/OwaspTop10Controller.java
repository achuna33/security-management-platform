package com.audit.controller;

import com.audit.dto.OwaspTop10Dto;
import com.audit.dto.OwaspTop10ImportResultDto;
import com.audit.model.OwaspTop10;
import com.audit.service.OwaspTop10Service;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/owasp-top10")
public class OwaspTop10Controller {
    private static final Logger logger = LoggerFactory.getLogger(OwaspTop10Controller.class);

    @Autowired
    private OwaspTop10Service owaspTop10Service;

    // 获取所有OWASP Top 10漏洞
    @GetMapping
    public ResponseEntity<List<OwaspTop10Dto>> getAllVulnerabilities() {
        logger.info("Fetching all OWASP Top 10 vulnerabilities");
        List<OwaspTop10Dto> vulnerabilities = owaspTop10Service.getAllVulnerabilities().stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        logger.info("Fetched {} vulnerabilities", vulnerabilities.size());
        return new ResponseEntity<>(vulnerabilities, HttpStatus.OK);
    }

    @GetMapping("/export")
    public ResponseEntity<byte[]> exportVulnerabilities() {
        logger.info("Exporting OWASP Top 10 vulnerabilities");
        try {
            byte[] bytes = owaspTop10Service.exportXlsx();
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.parseMediaType(
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"));
            headers.setContentDisposition(ContentDisposition.attachment()
                    .filename("OWASP_Top10.xlsx", StandardCharsets.UTF_8)
                    .build());
            return new ResponseEntity<>(bytes, headers, HttpStatus.OK);
        } catch (IOException e) {
            logger.error("Export OWASP Top 10 failed: {}", e.getMessage(), e);
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    @PostMapping("/import")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<Object> importVulnerabilities(@RequestParam("file") MultipartFile file) {
        logger.info("Importing OWASP Top 10 vulnerabilities from file: {}",
                file == null ? null : file.getOriginalFilename());
        try {
            OwaspTop10ImportResultDto result = owaspTop10Service.importXlsx(file);
            return ResponseEntity.ok(result);
        } catch (IllegalArgumentException e) {
            logger.warn("Import OWASP Top 10 rejected: {}", e.getMessage());
            return new ResponseEntity<Object>(e.getMessage(), HttpStatus.BAD_REQUEST);
        } catch (IOException e) {
            logger.error("Import OWASP Top 10 failed: {}", e.getMessage(), e);
            return new ResponseEntity<Object>("读取导入文件失败，请确认文件格式为 Excel", HttpStatus.BAD_REQUEST);
        }
    }

    // 根据ID获取漏洞
    @GetMapping("/{id}")
    public ResponseEntity<Object> getVulnerabilityById(@PathVariable Long id) {
        logger.info("Fetching vulnerability by ID: {}", id);
        return owaspTop10Service.getVulnerabilityById(id)
                .map(vulnerability -> new ResponseEntity<Object>(convertToDto(vulnerability), HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Vulnerability not found", HttpStatus.NOT_FOUND));
    }

    // 根据类别获取漏洞
    @GetMapping("/category/{category}")
    public ResponseEntity<Object> getVulnerabilityByCategory(@PathVariable String category) {
        logger.info("Fetching vulnerability by category: {}", category);
        return owaspTop10Service.getVulnerabilityByCategory(category)
                .map(vulnerability -> new ResponseEntity<Object>(convertToDto(vulnerability), HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Vulnerability not found with category: " + category, HttpStatus.NOT_FOUND));
    }

    // 根据名称获取漏洞
    @GetMapping("/name/{name}")
    public ResponseEntity<Object> getVulnerabilityByName(@PathVariable String name) {
        logger.info("Fetching vulnerability by name: {}", name);
        return owaspTop10Service.getVulnerabilityByName(name)
                .map(vulnerability -> new ResponseEntity<Object>(convertToDto(vulnerability), HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Vulnerability not found with name: " + name, HttpStatus.NOT_FOUND));
    }

    // 根据严重程度获取漏洞
    @GetMapping("/severity/{severity}")
    public ResponseEntity<List<OwaspTop10Dto>> getVulnerabilitiesBySeverity(@PathVariable String severity) {
        logger.info("Fetching vulnerabilities by severity: {}", severity);
        List<OwaspTop10Dto> vulnerabilities = owaspTop10Service.getVulnerabilitiesBySeverity(severity).stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        logger.info("Fetched {} vulnerabilities with severity: {}", vulnerabilities.size(), severity);
        return new ResponseEntity<>(vulnerabilities, HttpStatus.OK);
    }

    // 创建漏洞
    @PostMapping
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<OwaspTop10Dto> createVulnerability(@RequestBody OwaspTop10Dto vulnerabilityDto) {
        logger.info("Creating new vulnerability: {}", vulnerabilityDto.getName());
        OwaspTop10 vulnerability = convertToEntity(vulnerabilityDto);
        OwaspTop10 createdVulnerability = owaspTop10Service.createVulnerability(vulnerability);
        return new ResponseEntity<>(convertToDto(createdVulnerability), HttpStatus.CREATED);
    }

    // 更新漏洞
    @PutMapping("/{id}")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<Object> updateVulnerability(@PathVariable Long id, @RequestBody OwaspTop10Dto vulnerabilityDto) {
        logger.info("Updating vulnerability with ID: {}", id);
        OwaspTop10 vulnerabilityDetails = convertToEntity(vulnerabilityDto);
        return owaspTop10Service.updateVulnerability(id, vulnerabilityDetails)
                .map(vulnerability -> new ResponseEntity<Object>(convertToDto(vulnerability), HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Vulnerability not found with ID: " + id, HttpStatus.NOT_FOUND));
    }

    // 删除漏洞
    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<Object> deleteVulnerability(@PathVariable Long id) {
        logger.info("Deleting vulnerability with ID: {}", id);
        boolean deleted = owaspTop10Service.deleteVulnerability(id);
        if (deleted) {
            return new ResponseEntity<Object>("Vulnerability deleted successfully", HttpStatus.OK);
        } else {
            return new ResponseEntity<Object>("Vulnerability not found with ID: " + id, HttpStatus.NOT_FOUND);
        }
    }

    // 转换实体为DTO
    private OwaspTop10Dto convertToDto(OwaspTop10 vulnerability) {
        return new OwaspTop10Dto(
                vulnerability.getId(),
                vulnerability.getCategory(),
                vulnerability.getName(),
                vulnerability.getDescription(),
                vulnerability.getSeverity(),
                vulnerability.getRemediation(),
                vulnerability.getAttackExample(),
                vulnerability.getCreatedAt(),
                vulnerability.getUpdatedAt()
        );
    }

    // 转换DTO为实体
    private OwaspTop10 convertToEntity(OwaspTop10Dto vulnerabilityDto) {
        OwaspTop10 vulnerability = new OwaspTop10();
        vulnerability.setId(vulnerabilityDto.getId());
        vulnerability.setCategory(vulnerabilityDto.getCategory());
        vulnerability.setName(vulnerabilityDto.getName());
        vulnerability.setDescription(vulnerabilityDto.getDescription());
        vulnerability.setSeverity(vulnerabilityDto.getSeverity());
        vulnerability.setRemediation(vulnerabilityDto.getRemediation());
        vulnerability.setAttackExample(vulnerabilityDto.getAttackExample());
        vulnerability.setCreatedAt(vulnerabilityDto.getCreatedAt());
        vulnerability.setUpdatedAt(vulnerabilityDto.getUpdatedAt());
        return vulnerability;
    }
}
