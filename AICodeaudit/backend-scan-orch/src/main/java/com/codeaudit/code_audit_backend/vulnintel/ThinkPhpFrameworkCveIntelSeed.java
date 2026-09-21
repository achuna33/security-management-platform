package com.codeaudit.code_audit_backend.vulnintel;

import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 幂等写入 Packagist {@code topthink/framework} × CVE-2018-20062（5.0.0–5.0.23）。
 * 不映射 {@code topthink/think}。查询仍走 {@code VulnIntelQueryService.lookupPackageFindings}。
 */
@Component
@Slf4j
public class ThinkPhpFrameworkCveIntelSeed implements ApplicationRunner {

    private static final String SUMMARY =
            "ThinkPHP 5.0.x invokefunction 未授权远程代码执行。升级至控制器名正则生效的版本（≥5.0.24）。";

    private final VulnIntelEntryRepository entryRepository;

    public ThinkPhpFrameworkCveIntelSeed(VulnIntelEntryRepository entryRepository) {
        this.entryRepository = entryRepository;
    }

    @Override
    public void run(ApplicationArguments args) {
        try {
            upsert();
        } catch (Exception ex) {
            log.warn("ThinkPHP CVE-2018-20062 情报种子失败（不阻断启动）: {}", ex.getMessage());
        }
    }

    VulnIntelEntry upsert() {
        List<VulnIntelEntry> existing = entryRepository.findByOsvIdIgnoreCase(ThinkPhpFrameworkCveIntel.CVE_ID);
        for (VulnIntelEntry entry : existing) {
            if (isTargetPackage(entry)) {
                applyFields(entry);
                return entryRepository.save(entry);
            }
        }
        VulnIntelEntry created = new VulnIntelEntry();
        created.setEcosystem(ThinkPhpFrameworkCveIntel.ECOSYSTEM);
        created.setPackageName(ThinkPhpFrameworkCveIntel.PACKAGE_NAME);
        created.setOsvId(ThinkPhpFrameworkCveIntel.CVE_ID);
        applyFields(created);
        log.info("已写入 ThinkPHP 情报 CVE-2018-20062 packagist:topthink/framework [5.0.0, 5.0.23]");
        return entryRepository.save(created);
    }

    static void applyFields(VulnIntelEntry entry) {
        entry.setCveIds(ThinkPhpFrameworkCveIntel.CVE_ID);
        entry.setPrimaryCve(ThinkPhpFrameworkCveIntel.CVE_ID);
        entry.setSeverity("CRITICAL");
        entry.setSummary(SUMMARY);
        entry.setAffectedVersions(ThinkPhpFrameworkCveIntel.affectedVersionsJson());
        entry.setDetailsUrl("https://nvd.nist.gov/vuln/detail/" + ThinkPhpFrameworkCveIntel.CVE_ID);
        entry.setSyncedAt(LocalDateTime.now());
        if (entry.getPublished() == null) {
            entry.setPublished(LocalDateTime.of(2018, 12, 10, 0, 0));
        }
    }

    static boolean isTargetPackage(VulnIntelEntry entry) {
        return entry != null
                && ThinkPhpFrameworkCveIntel.ECOSYSTEM.equals(entry.getEcosystem())
                && ThinkPhpFrameworkCveIntel.PACKAGE_NAME.equals(entry.getPackageName());
    }

    static boolean isThinkSkeletonPackage(String packageName) {
        return StringUtils.hasText(packageName) && "topthink/think".equalsIgnoreCase(packageName.trim());
    }
}
