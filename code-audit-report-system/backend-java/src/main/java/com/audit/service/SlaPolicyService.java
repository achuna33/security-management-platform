package com.audit.service;

import com.audit.dto.SlaPolicyDto;
import com.audit.model.SlaPolicy;
import com.audit.model.Vulnerability;
import com.audit.repository.SlaPolicyRepository;
import com.audit.repository.VulnerabilityRepository;
import com.audit.util.DateUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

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

    @Autowired
    private VulnerabilityRepository vulnerabilityRepository;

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
        return calculateDueDateValue(severity, LocalDate.now());
    }

    /**
     * 按危害等级对应的 SLA 修复天数，从基准日起算修复期限。
     * 基准日优先使用发现日期，缺失时使用当天。
     */
    public LocalDate calculateDueDateValue(String severity, LocalDate baseDate) {
        int days = getFixDaysForSeverity(severity);
        LocalDate base = baseDate != null ? baseDate : LocalDate.now();
        return base.plusDays(days);
    }

    /**
     * 漏洞尚无修复期限时，按危害等级套用 SLA 策略写入 dueDate / dueDateValue。
     *
     * @return true 表示本次写入了期限
     */
    public boolean applyDueDateIfMissing(Vulnerability vulnerability) {
        if (vulnerability == null) {
            return false;
        }
        if (StringUtils.hasText(vulnerability.getDueDate()) || vulnerability.getDueDateValue() != null) {
            return false;
        }
        if (!StringUtils.hasText(vulnerability.getSeverity())) {
            return false;
        }
        LocalDate base = DateUtil.parseFlexibleDate(vulnerability.getDiscoveryDate()).orElse(LocalDate.now());
        LocalDate due = calculateDueDateValue(vulnerability.getSeverity(), base);
        vulnerability.setDueDateValue(due);
        vulnerability.setDueDate(DateUtil.toChineseDate(due));
        return true;
    }

    /**
     * 回填缺少修复期限的存量漏洞（跳过「无漏洞」占位记录）。
     */
    @Transactional
    public int backfillMissingDueDates() {
        List<Vulnerability> missing = vulnerabilityRepository.findMissingDueDateForSlaBackfill();
        int updated = 0;
        for (Vulnerability vulnerability : missing) {
            if (applyDueDateIfMissing(vulnerability)) {
                vulnerabilityRepository.save(vulnerability);
                updated++;
            }
        }
        return updated;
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
