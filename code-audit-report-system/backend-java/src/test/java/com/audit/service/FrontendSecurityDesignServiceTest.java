package com.audit.service;

import com.audit.exception.ResourceNotFoundException;
import com.audit.model.FrontendApplicationType;
import com.audit.model.FrontendImplementationMode;
import com.audit.model.FrontendSecurityDesign;
import com.audit.repository.FrontendSecurityDesignRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class FrontendSecurityDesignServiceTest {

    @Mock
    private FrontendSecurityDesignRepository repository;

    @InjectMocks
    private FrontendSecurityDesignService service;

    @Test
    void createTrimsEditableTextAndPersistsDesign() {
        FrontendSecurityDesign design = new FrontendSecurityDesign();
        design.setApplicationType(FrontendApplicationType.WEB);
        design.setCategory("  界面输入 ");
        design.setDesignPoint(" 用户输入校验 ");
        design.setDefinition("  输入定义  ");
        design.setImplementationSteps("   ");
        when(repository.save(any(FrontendSecurityDesign.class))).thenAnswer(invocation -> invocation.getArgument(0));

        FrontendSecurityDesign saved = service.create(design);

        assertEquals("界面输入", saved.getCategory());
        assertEquals("用户输入校验", saved.getDesignPoint());
        assertEquals("输入定义", saved.getDefinition());
        assertNull(saved.getImplementationSteps());
        verify(repository).save(design);
    }

    @Test
    void updateCopiesAllGuideFieldsToExistingRecord() {
        FrontendSecurityDesign existing = new FrontendSecurityDesign();
        existing.setId(7L);
        when(repository.findById(7L)).thenReturn(Optional.of(existing));
        when(repository.save(any(FrontendSecurityDesign.class))).thenAnswer(invocation -> invocation.getArgument(0));

        FrontendSecurityDesign details = new FrontendSecurityDesign();
        details.setApplicationType(FrontendApplicationType.APP);
        details.setCategory("数据安全");
        details.setDesignPoint("禁止代码明文硬编码密钥");
        details.setDefinition("定义");
        details.setDesignGoal("目标");
        details.setDesignDetails("细则");
        details.setImplementationSteps("步骤");
        details.setImplementationMode(FrontendImplementationMode.SELF_DEVELOPED);
        details.setRemarks("备注");

        FrontendSecurityDesign updated = service.update(7L, details);

        assertEquals(7L, updated.getId());
        assertEquals(FrontendApplicationType.APP, updated.getApplicationType());
        assertEquals("数据安全", updated.getCategory());
        assertEquals(FrontendImplementationMode.SELF_DEVELOPED, updated.getImplementationMode());
        assertEquals("备注", updated.getRemarks());
        ArgumentCaptor<FrontendSecurityDesign> captor = ArgumentCaptor.forClass(FrontendSecurityDesign.class);
        verify(repository).save(captor.capture());
        assertEquals("细则", captor.getValue().getDesignDetails());
    }

    @Test
    void deleteRejectsUnknownDesign() {
        when(repository.findById(99L)).thenReturn(Optional.empty());

        assertThrows(ResourceNotFoundException.class, () -> service.delete(99L));
    }
}
