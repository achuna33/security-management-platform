package com.codeaudit.code_audit_backend.vulnintel;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
public class VulnIntelSyncProgressHelper {

    private final Map<String, Integer> expectedFilesByEco = new LinkedHashMap<String, Integer>();

    public VulnIntelSyncProgressHelper(
            @Value("${vuln.intel.sync.expected-files.Maven:6637}") int mavenExpected,
            @Value("${vuln.intel.sync.expected-files.npm:220383}") int npmExpected,
            @Value("${vuln.intel.sync.expected-files.PyPI:12000}") int pypiExpected,
            @Value("${vuln.intel.sync.expected-files.Packagist:8000}") int packagistExpected,
            @Value("${vuln.intel.sync.expected-files.Go:50000}") int goExpected,
            @Value("${vuln.intel.sync.expected-files.crates.io:15000}") int cratesExpected,
            @Value("${vuln.intel.sync.expected-files.RubyGems:6000}") int rubyExpected,
            @Value("${vuln.intel.sync.expected-files.NuGet:25000}") int nugetExpected,
            @Value("${vuln.intel.sync.expected-files.Pub:3000}") int pubExpected,
            @Value("${vuln.intel.sync.expected-files.CocoaPods:2000}") int cocoapodsExpected) {
        expectedFilesByEco.put("Maven", mavenExpected);
        expectedFilesByEco.put("npm", npmExpected);
        expectedFilesByEco.put("PyPI", pypiExpected);
        expectedFilesByEco.put("Packagist", packagistExpected);
        expectedFilesByEco.put("Go", goExpected);
        expectedFilesByEco.put("crates.io", cratesExpected);
        expectedFilesByEco.put("RubyGems", rubyExpected);
        expectedFilesByEco.put("NuGet", nugetExpected);
        expectedFilesByEco.put("Pub", pubExpected);
        expectedFilesByEco.put("CocoaPods", cocoapodsExpected);
    }

    public int expectedFilesForEcosystems(List<String> ecosystems) {
        int total = 0;
        for (String eco : ecosystems) {
            Integer n = expectedFilesByEco.get(eco);
            if (n != null) {
                total += n;
            }
        }
        return total > 0 ? total : 1;
    }

    public int expectedFilesForEcosystem(String ecosystem) {
        if (!org.springframework.util.StringUtils.hasText(ecosystem)) {
            return 1;
        }
        Integer single = expectedFilesByEco.get(ecosystem);
        return single != null && single > 0 ? single : 1;
    }

    public int expectedFilesForRun(VulnIntelSyncRun run, List<String> configuredEcosystems) {
        if (run == null) {
            return 1;
        }
        if ("all".equalsIgnoreCase(run.getEcosystem()) || !org.springframework.util.StringUtils.hasText(run.getEcosystem())) {
            return expectedFilesForEcosystems(configuredEcosystems);
        }
        Integer single = expectedFilesByEco.get(run.getEcosystem());
        return single != null && single > 0 ? single : 1;
    }

    public int computePercent(int filesProcessed, int expectedFiles) {
        if (expectedFiles <= 0) {
            return 0;
        }
        int pct = (int) Math.round(filesProcessed * 100.0 / expectedFiles);
        if (pct < 0) {
            return 0;
        }
        if (pct > 99 && filesProcessed < expectedFiles) {
            return 99;
        }
        return Math.min(pct, 100);
    }
}
