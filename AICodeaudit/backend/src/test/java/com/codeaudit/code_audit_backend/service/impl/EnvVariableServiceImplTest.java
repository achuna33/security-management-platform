package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class EnvVariableServiceImplTest {

    @Mock
    private EnvVariableRepository envVariableRepository;

    @InjectMocks
    private EnvVariableServiceImpl envVariableService;

    @Test
    void getValueAsList_splitsStringValueByCommaSemicolonAndNewline() {
        EnvVariable envVariable = new EnvVariable();
        envVariable.setVarName("Unzip_file_blackList");
        envVariable.setVarType("STRING");
        envVariable.setVarValue("__MACOSX/\nWEB-INF/lib/;BOOT-INF/lib/,META-INF/");
        envVariable.setEnabled(true);

        when(envVariableRepository.findByVarName("Unzip_file_blackList"))
                .thenReturn(Optional.of(envVariable));

        assertEquals(
                Arrays.asList("__MACOSX/", "WEB-INF/lib/", "BOOT-INF/lib/", "META-INF/"),
                envVariableService.getValueAsList("Unzip_file_blackList"));
    }

    @Test
    void updateWithMaskedPlaceholderKeepsStoredValue() {
        EnvVariable existing = new EnvVariable();
        existing.setId(1L);
        existing.setVarName("DIFY_API_KEY");
        existing.setVarValue("sk-real-secret");
        existing.setVarType("STRING");
        existing.setEnabled(true);
        when(envVariableRepository.findById(1L)).thenReturn(Optional.of(existing));
        when(envVariableRepository.save(org.mockito.ArgumentMatchers.any(EnvVariable.class)))
                .thenAnswer(inv -> inv.getArgument(0));

        // 编辑表单把脱敏占位符原样提交 = 不修改原值
        EnvVariable incoming = new EnvVariable();
        incoming.setVarName("DIFY_API_KEY");
        incoming.setVarValue(EnvVariable.MASKED_VALUE);
        incoming.setVarType("STRING");
        incoming.setEnabled(true);

        assertEquals("sk-real-secret", envVariableService.update(1L, incoming).getVarValue());

        // 非占位符的正常新值照常写入
        incoming.setVarValue("sk-rotated");
        assertEquals("sk-rotated", envVariableService.update(1L, incoming).getVarValue());
    }
}
