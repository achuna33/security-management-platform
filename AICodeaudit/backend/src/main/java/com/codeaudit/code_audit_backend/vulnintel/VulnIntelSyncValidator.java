package com.codeaudit.code_audit_backend.vulnintel;

import com.codeaudit.code_audit_backend.component.EcosystemNormalizer;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * 同步结果校验：文件数、条目数骤降、金丝雀 CVE。
 */
@Component
@RequiredArgsConstructor
public class VulnIntelSyncValidator {

    private final VulnIntelEntryRepository entryRepository;
    private final VulnIntelSyncProgressHelper progressHelper;

    @Value("${vuln.intel.sync.validate.min-files-ratio:0.90}")
    private double minFilesRatio;

    @Value("${vuln.intel.sync.validate.min-entries-ratio:0.90}")
    private double minEntriesRatio;

    @Value("${vuln.intel.sync.validate.min-entries-before:100}")
    private long minEntriesBefore;

    public List<String> validateAfterImport(
            String ecosystem,
            VulnIntelSyncWorker.SyncCounts counts,
            long entriesBefore) {
        List<String> issues = new ArrayList<String>();
        if (counts == null || counts.skippedUnchanged) {
            return issues;
        }
        int expectedFiles = progressHelper.expectedFilesForEcosystem(ecosystem);
        if (expectedFiles > 0 && counts.filesProcessed > 0) {
            int threshold = (int) Math.floor(expectedFiles * minFilesRatio);
            if (counts.filesProcessed < threshold) {
                issues.add(ecosystem + ": 导入 advisory 数偏少（"
                        + counts.filesProcessed + "/" + expectedFiles + "，阈值 " + threshold + "）");
            }
        }
        long entriesAfter = entryRepository.countByEcosystem(ecosystem);
        if (entriesBefore >= minEntriesBefore && entriesAfter > 0) {
            long threshold = (long) Math.floor(entriesBefore * minEntriesRatio);
            if (entriesAfter < threshold) {
                issues.add(ecosystem + ": 漏洞条目数骤降（"
                        + entriesAfter + "/" + entriesBefore + "，阈值 " + threshold + "）");
            }
        }
        if ("Maven".equals(ecosystem) && entriesAfter > 0) {
            List<VulnIntelEntry> canary = entryRepository.findByCveIdMatch("CVE-2021-44228");
            boolean found = false;
            for (VulnIntelEntry entry : canary) {
                if ("Maven".equals(entry.getEcosystem())) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                issues.add("Maven: 金丝雀校验未命中 CVE-2021-44228（log4shell），请检查导入是否完整");
            }
        }
        if (EcosystemNormalizer.PYPI.equals(ecosystem) && entriesAfter > 0) {
            List<Object[]> canary = entryRepository.findDistinctPackagesByPrefix(
                    EcosystemNormalizer.PYPI, "pillow", 1);
            if (canary == null || canary.isEmpty()) {
                issues.add("PyPI: 金丝雀校验未命中 pillow 相关条目，请检查导入是否完整");
            }
        }
        return issues;
    }
}
