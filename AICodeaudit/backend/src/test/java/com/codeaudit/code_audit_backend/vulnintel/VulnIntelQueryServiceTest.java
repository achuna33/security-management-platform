package com.codeaudit.code_audit_backend.vulnintel;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;

import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class VulnIntelQueryServiceTest {

    @Mock
    private VulnIntelEntryRepository entryRepository;

    private VulnIntelQueryService service;

    @BeforeEach
    void setUp() {
        service = new VulnIntelQueryService(entryRepository, enabledScaConfig());
    }

    @Test
    void searchLocalSkipsFullTextQueryWhenIndexIsMissing() {
        when(entryRepository.findDistinctPackagesByPrefix(anyString(), anyString(), anyInt()))
                .thenReturn(Collections.<Object[]>emptyList());
        when(entryRepository.hasPackageNameFullTextIndex()).thenReturn(false);
        when(entryRepository.findDistinctPackagesByContains(anyString(), anyString(), anyInt()))
                .thenReturn(Collections.<Object[]>emptyList());

        service.searchLocal("spring-core", "Maven");

        verify(entryRepository, never()).findDistinctPackagesByFullText(anyString(), anyString(), anyInt());
        verify(entryRepository).findDistinctPackagesByContains("Maven", "spring-core", 12);
    }

    private ScaRuntimeConfig enabledScaConfig() {
        return new ScaRuntimeConfig(
                true, true, 500, 3, false, true, true, false, true, true, true,
                false, "syft", 180);
    }
}
