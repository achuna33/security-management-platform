package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.integration.vulnops.dto.SystemMappingDto;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class VulnOpsSystemSyncServiceTest {

    @Mock
    private VulnOpsIntegrationProperties properties;
    @Mock
    private VulnOpsApiClient apiClient;
    @Mock
    private SystemMappingRepository mappingRepository;
    @Mock
    private SystemRepository systemRepository;
    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private SystemMappingMatcher matcher;
    @Mock
    private ObjectProvider<VulnOpsFindingSyncService> findingSyncServiceProvider;

    @InjectMocks
    private VulnOpsSystemSyncService syncService;

    @Test
    void listMappingsQueriesRepositoryWithPageable() {
        Pageable pageable = PageRequest.of(1, 2);
        SystemMapping mapping = new SystemMapping();
        mapping.setId(8L);
        mapping.setSastSystemId(18L);
        mapping.setSastSystemName("支付系统");
        mapping.setStatus(SystemMappingStatus.CONFIRMED.getCode());
        when(mappingRepository.findAll(pageable))
                .thenReturn(new PageImpl<>(Collections.singletonList(mapping), pageable, 5));
        when(projectRepository.findBySystemId(18L)).thenReturn(Collections.<Project>emptyList());

        Page<SystemMappingDto> result = syncService.listMappings(pageable);

        assertEquals(1, result.getNumber());
        assertEquals(2, result.getSize());
        assertEquals(5, result.getTotalElements());
        assertEquals(18L, result.getContent().get(0).getSastSystemId());
        verify(mappingRepository).findAll(pageable);
    }
}
