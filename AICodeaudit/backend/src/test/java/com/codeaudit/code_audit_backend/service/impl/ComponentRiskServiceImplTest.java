package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.config.ScaSettingsDefaults;
import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.dto.ComponentRiskPackageDTO;
import com.codeaudit.code_audit_backend.vulnintel.ComponentRiskQueryCache;
import com.codeaudit.code_audit_backend.vulnintel.ComponentRiskRegistryClient;
import com.codeaudit.code_audit_backend.vulnintel.ThinkPhpFrameworkCveIntel;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ComponentRiskServiceImplTest {

    @Mock
    private VulnIntelQueryService vulnIntelQueryService;

    @Mock
    private ComponentRiskRegistryClient registryClient;

    @Test
    void lookupPackageVulnerabilities_usesLocalOnlyDuringScanEvenWhenOnlineFallbackEnabled() {
        ScaRuntimeConfig runtimeConfig = new ScaRuntimeConfig(
                ScaSettingsDefaults.SCAN_ENABLED,
                ScaSettingsDefaults.FAIL_SOFT,
                ScaSettingsDefaults.MAX_PACKAGES,
                ScaSettingsDefaults.JAR_UNPACK_MAX_DEPTH,
                ScaSettingsDefaults.INCLUDE_TEST_SCOPE,
                ScaSettingsDefaults.REQUIRE_RESOLVED_VERSION,
                ScaSettingsDefaults.REACHABILITY_ENABLED,
                ScaSettingsDefaults.SYNC_TO_AI_QUEUE,
                ScaSettingsDefaults.VULN_INTEL_ENABLED,
                true,
                true,
                ScaSettingsDefaults.SYFT_ENABLED,
                ScaSettingsDefaults.SYFT_BINARY,
                ScaSettingsDefaults.SYFT_TIMEOUT_SECONDS);
        ComponentRiskServiceImpl service = new ComponentRiskServiceImpl(
                vulnIntelQueryService,
                new ComponentRiskQueryCache(),
                registryClient,
                runtimeConfig);

        VulnIntelQueryService.LocalSearchResult local = new VulnIntelQueryService.LocalSearchResult();
        ComponentRiskPackageDTO pkg = new ComponentRiskPackageDTO();
        pkg.setEcosystem("Maven");
        pkg.setPackageName("org.slf4j:slf4j-api");
        local.packages.add(pkg);
        when(vulnIntelQueryService.hasLocalData()).thenReturn(true);
        when(vulnIntelQueryService.searchLocal("slf4j-api", "Maven")).thenReturn(local);
        when(vulnIntelQueryService.lookupPackageFindings("Maven", "slf4j-api"))
                .thenReturn(Collections.<ComponentRiskFindingDTO>emptyList());
        when(vulnIntelQueryService.lookupPackageFindings("Maven", "org.slf4j:slf4j-api"))
                .thenReturn(Collections.<ComponentRiskFindingDTO>emptyList());

        List<ComponentRiskFindingDTO> findings = service.lookupPackageVulnerabilities(
                "Maven", "slf4j-api", "1.7.36", null);

        assertTrue(findings.isEmpty());
        verify(registryClient, never()).getRestTemplate();
    }

    @Test
    void lookupPackageVulnerabilities_thinkPhpFrameworkRange() {
        ScaRuntimeConfig runtimeConfig = new ScaRuntimeConfig(
                ScaSettingsDefaults.SCAN_ENABLED,
                ScaSettingsDefaults.FAIL_SOFT,
                ScaSettingsDefaults.MAX_PACKAGES,
                ScaSettingsDefaults.JAR_UNPACK_MAX_DEPTH,
                ScaSettingsDefaults.INCLUDE_TEST_SCOPE,
                ScaSettingsDefaults.REQUIRE_RESOLVED_VERSION,
                ScaSettingsDefaults.REACHABILITY_ENABLED,
                ScaSettingsDefaults.SYNC_TO_AI_QUEUE,
                ScaSettingsDefaults.VULN_INTEL_ENABLED,
                true,
                true,
                ScaSettingsDefaults.SYFT_ENABLED,
                ScaSettingsDefaults.SYFT_BINARY,
                ScaSettingsDefaults.SYFT_TIMEOUT_SECONDS);
        ComponentRiskServiceImpl service = new ComponentRiskServiceImpl(
                vulnIntelQueryService,
                new ComponentRiskQueryCache(),
                registryClient,
                runtimeConfig);

        ComponentRiskFindingDTO finding = new ComponentRiskFindingDTO();
        finding.setVulnId(ThinkPhpFrameworkCveIntel.CVE_ID);
        finding.setAffectedVersions(ThinkPhpFrameworkCveIntel.affectedVersionLabels());
        when(vulnIntelQueryService.hasLocalData()).thenReturn(true);
        when(vulnIntelQueryService.searchLocal("topthink/framework", "Packagist"))
                .thenReturn(new VulnIntelQueryService.LocalSearchResult());
        when(vulnIntelQueryService.lookupPackageFindings("Packagist", "topthink/framework"))
                .thenReturn(Collections.singletonList(finding));

        assertEquals(1, service.lookupPackageVulnerabilities(
                "Packagist", "topthink/framework", "5.0.23", null).size());
        assertTrue(service.lookupPackageVulnerabilities(
                "Packagist", "topthink/framework", "5.0.24", null).isEmpty());
        assertTrue(service.lookupPackageVulnerabilities(
                "Packagist", "topthink/framework", "5.1.0", null).isEmpty());
        verify(registryClient, never()).getRestTemplate();
    }
}
