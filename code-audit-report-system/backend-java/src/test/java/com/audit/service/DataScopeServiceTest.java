package com.audit.service;

import com.audit.model.DataScopeAssignment;
import com.audit.model.User;
import com.audit.repository.DataScopeAssignmentRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DataScopeServiceTest {
    @Mock
    private DataScopeAssignmentRepository repository;

    @InjectMocks
    private DataScopeService dataScopeService;

    @Test
    void userAndRoleBusinessLineScopesAreMerged() {
        User user = new User();
        user.setId(12L);
        user.setRole("developer");

        when(repository.findBySubjectTypeAndSubjectCodeAndEffect(
                DataScopeAssignment.SUBJECT_USER, "12", DataScopeAssignment.EFFECT_ALLOW))
                .thenReturn(Collections.singletonList(scope(
                        DataScopeAssignment.SUBJECT_USER, "12", DataScopeAssignment.SCOPE_BUSINESS_LINE, "核心战队")));
        when(repository.findBySubjectTypeAndSubjectCodeInAndEffect(
                DataScopeAssignment.SUBJECT_ROLE, Collections.singleton("developer"), DataScopeAssignment.EFFECT_ALLOW))
                .thenReturn(Collections.singletonList(scope(
                        DataScopeAssignment.SUBJECT_ROLE, "developer", DataScopeAssignment.SCOPE_BUSINESS_LINE, "支付战队")));

        assertEquals(2, dataScopeService.getAllowedBusinessLines(user).size());
        assertTrue(dataScopeService.getAllowedBusinessLines(user).contains("核心战队"));
        assertTrue(dataScopeService.getAllowedBusinessLines(user).contains("支付战队"));
    }

    @Test
    void allScopeCanBeGrantedByRole() {
        User user = new User();
        user.setId(12L);
        user.setRole("auditor_limited");

        when(repository.findBySubjectTypeAndSubjectCodeAndEffect(
                DataScopeAssignment.SUBJECT_USER, "12", DataScopeAssignment.EFFECT_ALLOW))
                .thenReturn(Collections.emptyList());
        when(repository.findBySubjectTypeAndSubjectCodeInAndEffect(
                DataScopeAssignment.SUBJECT_ROLE, Collections.singleton("auditor_limited"), DataScopeAssignment.EFFECT_ALLOW))
                .thenReturn(Arrays.asList(scope(
                        DataScopeAssignment.SUBJECT_ROLE, "auditor_limited", DataScopeAssignment.SCOPE_ALL, "")));

        assertTrue(dataScopeService.hasAllScope(user));
    }

    private DataScopeAssignment scope(String subjectType, String subjectCode, String scopeType, String scopeValue) {
        DataScopeAssignment assignment = new DataScopeAssignment();
        assignment.setSubjectType(subjectType);
        assignment.setSubjectCode(subjectCode);
        assignment.setScopeType(scopeType);
        assignment.setScopeValue(scopeValue);
        assignment.setEffect(DataScopeAssignment.EFFECT_ALLOW);
        return assignment;
    }
}
