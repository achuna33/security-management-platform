package com.audit.service;

import com.audit.model.OwaspTop10;
import com.audit.repository.OwaspTop10Repository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;

@Service
public class OwaspTop10Service {
    private static final Logger logger = LoggerFactory.getLogger(OwaspTop10Service.class);
    
    @Autowired
    private OwaspTop10Repository owaspTop10Repository;
    
    // 获取所有OWASP Top 10漏洞
    public List<OwaspTop10> getAllVulnerabilities() {
        logger.debug("Fetching all OWASP Top 10 vulnerabilities");
        return owaspTop10Repository.findAll();
    }
    
    // 根据ID获取漏洞
    public Optional<OwaspTop10> getVulnerabilityById(Long id) {
        logger.debug("Finding vulnerability by ID: {}", id);
        return owaspTop10Repository.findById(id);
    }
    
    // 根据类别获取漏洞（如A1, A2等）
    public Optional<OwaspTop10> getVulnerabilityByCategory(String category) {
        logger.debug("Finding vulnerability by category: {}", category);
        return owaspTop10Repository.findByCategory(category);
    }
    
    // 根据名称获取漏洞
    public Optional<OwaspTop10> getVulnerabilityByName(String name) {
        logger.debug("Finding vulnerability by name: {}", name);
        return owaspTop10Repository.findByName(name);
    }
    
    // 根据严重程度获取漏洞
    public List<OwaspTop10> getVulnerabilitiesBySeverity(String severity) {
        logger.debug("Finding vulnerabilities by severity: {}", severity);
        return owaspTop10Repository.findBySeverity(severity);
    }
    
    // 创建漏洞
    public OwaspTop10 createVulnerability(OwaspTop10 vulnerability) {
        logger.info("Creating new vulnerability: {}", vulnerability.getName());
        return owaspTop10Repository.save(vulnerability);
    }
    
    // 更新漏洞
    public Optional<OwaspTop10> updateVulnerability(Long id, OwaspTop10 vulnerabilityDetails) {
        logger.info("Updating vulnerability with ID: {}", id);
        return owaspTop10Repository.findById(id)
                .map(vulnerability -> {
                    // 更新漏洞字段
                    vulnerability.setCategory(vulnerabilityDetails.getCategory());
                    vulnerability.setName(vulnerabilityDetails.getName());
                    vulnerability.setDescription(vulnerabilityDetails.getDescription());
                    vulnerability.setSeverity(vulnerabilityDetails.getSeverity());
                    vulnerability.setRemediation(vulnerabilityDetails.getRemediation());
                    vulnerability.setAttackExample(vulnerabilityDetails.getAttackExample());
                    return owaspTop10Repository.save(vulnerability);
                });
    }
    
    // 删除漏洞
    public boolean deleteVulnerability(Long id) {
        logger.info("Deleting vulnerability with ID: {}", id);
        return owaspTop10Repository.findById(id)
                .map(vulnerability -> {
                    owaspTop10Repository.delete(vulnerability);
                    return true;
                })
                .orElse(false);
    }
}