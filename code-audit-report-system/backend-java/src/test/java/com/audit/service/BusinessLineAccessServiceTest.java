package com.audit.service;

import com.audit.model.System;
import com.audit.model.User;
import com.audit.repository.SystemRepository;
import com.audit.repository.UserBusinessLineOverrideRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class BusinessLineAccessServiceTest {

    @Mock
    private UserBusinessLineOverrideRepository userBusinessLineOverrideRepository;

    @Mock
    private SystemRepository systemRepository;

    @Mock
    @SuppressWarnings("unused")
    private BusinessLineService businessLineService;

    @InjectMocks
    private BusinessLineAccessService businessLineAccessService;

    @Test
    void penetrationTesterHasAllBusinessLineAccess() {
        User user = new User();
        user.setRole("penetration_tester");

        when(systemRepository.findDistinctBusinessLines()).thenReturn(Arrays.asList("支付业务及能力战队", "智能风控战队"));
        when(systemRepository.findAll()).thenReturn(Arrays.asList(buildSystem(1L, "系统A"), buildSystem(2L, "系统B")));

        Set<String> lines = businessLineAccessService.getEffectiveBusinessLines(user);

        assertEquals(2, lines.size());
        assertTrue(lines.contains("支付业务及能力战队"));
        assertTrue(lines.contains("智能风控战队"));
        assertEquals(2, businessLineAccessService.getAccessibleSystems(user).size());
        assertEquals(Arrays.asList("支付业务及能力战队", "智能风控战队"), businessLineAccessService.getDistinctBusinessLinesForUser(user));
    }

    @Test
    void developerStillUsesExplicitOverrides() {
        User user = new User();
        user.setId(10L);
        user.setRole("developer");

        when(userBusinessLineOverrideRepository.findByUserId(10L)).thenReturn(Collections.singletonList(override("测试战队")));

        Set<String> lines = businessLineAccessService.getEffectiveBusinessLines(user);

        assertEquals(Collections.singleton("测试战队"), lines);
    }

    @Test
    void developerCanAccessSystemsBelongingToAssignedTeam() {
        User user = new User();
        user.setId(10L);
        user.setRole("developer");

        when(userBusinessLineOverrideRepository.findByUserId(10L))
                .thenReturn(Collections.singletonList(override("核心战队")));
        System teamSystem = buildSystem(1L, "核心交易系统");
        teamSystem.setBusinessLine("核心战队");
        when(systemRepository.findByBusinessLineIn(Collections.singleton("核心战队")))
                .thenReturn(Collections.singletonList(teamSystem));

        assertTrue(businessLineAccessService.canAccessSystemName(user, "核心交易系统"));
        assertFalse(businessLineAccessService.canAccessSystemName(user, "其他系统"));
    }

    private System buildSystem(Long id, String systemName) {
        System system = new System();
        system.setId(id);
        system.setSystemName(systemName);
        return system;
    }

    private com.audit.model.UserBusinessLineOverride override(String line) {
        com.audit.model.UserBusinessLineOverride override = new com.audit.model.UserBusinessLineOverride();
        override.setBusinessLine(line);
        return override;
    }
}
