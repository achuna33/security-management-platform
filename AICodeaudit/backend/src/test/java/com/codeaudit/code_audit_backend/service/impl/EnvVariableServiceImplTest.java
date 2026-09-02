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
}
