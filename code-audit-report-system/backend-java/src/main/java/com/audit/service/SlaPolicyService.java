package com.audit.service;

import com.audit.dto.SlaPolicyDto;
import com.audit.model.SlaPolicy;
import com.audit.repository.SlaPolicyRepository;
import com.audit.util.DateUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDate;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

@Service
public class SlaPolicyService {
    private static final Logger logger = LoggerFactory.getLogger(SlaPolicyService.class);
    private static final int DEFAULT_DAYS = 90;

    @Autowired
    private SlaPolicyRepository slaPolicyRepository;

    public void seedDefaultsIfEmpty() {
        if (slaPolicyRepository.count() > 0) {
            return;
        }
        logger.info("Seeding default SLA policies");
        List<SlaPolicy> defaults = Arrays.asList(
                policy("严重", 3),
                policy("高危", 7),
                policy("中危", 30),
                policy("低危", 90));
        slaPolicyRepository.saveAll(defaults);
    }

    public List<SlaPolicyDto> getAllPolicies() {
        return slaPolicyRepository.findAllByOrderByFixDaysAsc().stream()
                .map(this::toDto)
                .collect(Collectors.toList());
    }

    @Transactional
    public SlaPolicyDto updatePolicy(Long id, SlaPolicyDto dto) {
        SlaPolicy policy = slaPolicyRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("SLA 策略不存在"));
        if (dto.getFixDays() == null || dto.getFixDays() < 1 || dto.getFixDays() > 365) {
            throw new IllegalArgumentException("修复期限须在 1-365 天之间");
        }
        policy.setFixDays(dto.getFixDays());
        if (dto.getEnabled() != null) {
            policy.setEnabled(dto.getEnabled());
        }
        return toDto(slaPolicyRepository.save(policy));
    }

    public int getFixDaysForSeverity(String severity) {
        if (severity == null || severity.trim().isEmpty()) {
            return DEFAULT_DAYS;
        }
        String normalized = normalizeSeverity(severity);
        return slaPolicyRepository.findBySeverity(normalized)
                .filter(p -> Boolean.TRUE.equals(p.getEnabled()))
                .map(SlaPolicy::getFixDays)
                .orElseGet(() -> fallbackDays(normalized));
    }

    public String calculateDueDate(String severity) {
        return DateUtil.toChineseDate(calculateDueDateValue(severity));
    }

    public LocalDate calculateDueDateValue(String severity) {
        int days = getFixDaysForSeverity(severity);
        return LocalDate.now().plusDays(days);
    }

    private String normalizeSeverity(String severity) {
        String s = severity.trim();
        if ("高".equals(s)) {
            return "高危";
        }
        if ("中".equals(s)) {
            return "中危";
        }
        if ("低".equals(s)) {
            return "低危";
        }
        return s;
    }

    private int fallbackDays(String severity) {
        switch (severity) {
            case "严重":
                return 3;
            case "高危":
            case "高":
                return 7;
            case "中危":
                return 30;
            default:
                return DEFAULT_DAYS;
        }
    }

    private SlaPolicy policy(String severity, int days) {
        SlaPolicy p = new SlaPolicy();
        p.setSeverity(severity);
        p.setFixDays(days);
        p.setEnabled(true);
        return p;
    }

    private SlaPolicyDto toDto(SlaPolicy policy) {
        return new SlaPolicyDto(policy.getId(), policy.getSeverity(), policy.getFixDays(), policy.getEnabled());
    }
}
