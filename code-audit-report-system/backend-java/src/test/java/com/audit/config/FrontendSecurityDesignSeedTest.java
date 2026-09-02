package com.audit.config;

import com.audit.model.FrontendApplicationType;
import com.audit.model.FrontendSecurityDesign;
import com.audit.repository.FrontendSecurityDesignRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class FrontendSecurityDesignSeedTest {

    @Mock
    private FrontendSecurityDesignRepository repository;

    @Test
    void importsAllGuideEntriesWithExpectedApplicationCounts() {
        when(repository.count()).thenReturn(0L);
        when(repository.saveAll(anyList())).thenAnswer(invocation -> invocation.getArgument(0));

        FrontendSecurityDesignSeed seed = new FrontendSecurityDesignSeed(
                repository,
                new ObjectMapper().registerModule(new JavaTimeModule()));
        seed.run();

        ArgumentCaptor<List<FrontendSecurityDesign>> captor = ArgumentCaptor.forClass(List.class);
        verify(repository).saveAll(captor.capture());
        List<FrontendSecurityDesign> designs = captor.getValue();

        assertEquals(61, designs.size());
        assertEquals(21, countByType(designs, FrontendApplicationType.WEB));
        assertEquals(32, countByType(designs, FrontendApplicationType.APP));
        assertEquals(8, countByType(designs, FrontendApplicationType.MINI_PROGRAM));
        FrontendSecurityDesign first = designs.stream()
                .filter(item -> "启用HTTPS加密传输通道".equals(item.getDesignPoint()))
                .findFirst()
                .orElse(null);
        assertNotNull(first);
        assertEquals("2026-07-08", first.getGuideUpdatedAt().toString());
    }

    private long countByType(List<FrontendSecurityDesign> designs, FrontendApplicationType type) {
        return designs.stream()
                .filter(item -> item.getApplicationType() == type)
                .collect(Collectors.counting());
    }
}
