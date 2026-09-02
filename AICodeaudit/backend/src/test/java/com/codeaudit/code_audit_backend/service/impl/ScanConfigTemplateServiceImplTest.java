package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.ScanConfigTemplateDTO;
import com.codeaudit.code_audit_backend.model.ScanConfigTemplate;
import com.codeaudit.code_audit_backend.repository.ScanConfigTemplateRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ScanConfigTemplateServiceImplTest {

    @Mock
    private ScanConfigTemplateRepository templateRepository;

    private ScanConfigTemplateServiceImpl service;

    @BeforeEach
    void setUp() {
        service = new ScanConfigTemplateServiceImpl(templateRepository);
    }

    @Test
    void newTemplateAppliesGitRefreshAndSdkSearchDefaults() {
        when(templateRepository.findByNameIgnoreCase("Java 默认扫描"))
                .thenReturn(Optional.empty());
        when(templateRepository.save(any(ScanConfigTemplate.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        ScanConfigTemplateDTO result = service.saveTemplate(baseTemplate("Java 默认扫描"));

        ArgumentCaptor<ScanConfigTemplate> captor = ArgumentCaptor.forClass(ScanConfigTemplate.class);
        verify(templateRepository).save(captor.capture());
        assertTrue(Boolean.TRUE.equals(captor.getValue().getForceGitRefresh()));
        assertTrue(Boolean.TRUE.equals(captor.getValue().getSdkSourceSearchEnabled()));
        assertTrue(Boolean.TRUE.equals(result.getForceGitRefresh()));
        assertTrue(Boolean.TRUE.equals(result.getSdkSourceSearchEnabled()));
    }

    @Test
    void updatingTemplateAllowsItsOwnName() {
        ScanConfigTemplate existing = new ScanConfigTemplate();
        existing.setId(7L);
        existing.setName("Java 默认扫描");

        when(templateRepository.findById(7L)).thenReturn(Optional.of(existing));
        when(templateRepository.findByNameIgnoreCase("Java 默认扫描"))
                .thenReturn(Optional.of(existing));
        when(templateRepository.save(existing)).thenReturn(existing);

        ScanConfigTemplateDTO request = baseTemplate("Java 默认扫描");
        request.setForceGitRefresh(false);
        request.setSdkSourceSearchEnabled(true);

        ScanConfigTemplateDTO result = service.updateTemplate(7L, request);

        assertFalse(Boolean.TRUE.equals(existing.getForceGitRefresh()));
        assertTrue(Boolean.TRUE.equals(existing.getSdkSourceSearchEnabled()));
        assertFalse(Boolean.TRUE.equals(result.getForceGitRefresh()));
        assertTrue(Boolean.TRUE.equals(result.getSdkSourceSearchEnabled()));
    }

    @Test
    void newTemplateRejectsDuplicateName() {
        ScanConfigTemplate existing = new ScanConfigTemplate();
        existing.setId(7L);
        existing.setName("Java 默认扫描");

        when(templateRepository.findByNameIgnoreCase("Java 默认扫描"))
                .thenReturn(Optional.of(existing));

        IllegalArgumentException exception = assertThrows(
                IllegalArgumentException.class,
                () -> service.saveTemplate(baseTemplate("Java 默认扫描")));

        assertEquals("模板名称已存在，请更换名称", exception.getMessage());
    }

    private ScanConfigTemplateDTO baseTemplate(String name) {
        ScanConfigTemplateDTO dto = new ScanConfigTemplateDTO();
        dto.setName(name);
        dto.setLanguage("java源码");
        dto.setEngine("内置引擎");
        dto.setSecurityLevel(1);
        dto.setSendEmail("否");
        dto.setGitBranch("main");
        dto.setDefaultScanMode("incremental");
        return dto;
    }
}
