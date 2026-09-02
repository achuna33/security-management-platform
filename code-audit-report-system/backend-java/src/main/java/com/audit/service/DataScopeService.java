package com.audit.service;

import com.audit.model.DataScopeAssignment;
import com.audit.model.User;
import com.audit.repository.DataScopeAssignmentRepository;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class DataScopeService {
    private final DataScopeAssignmentRepository repository;

    public DataScopeService(DataScopeAssignmentRepository repository) {
        this.repository = repository;
    }

    public boolean hasAllScope(User user) {
        return effectiveAssignments(user).stream()
                .anyMatch(assignment -> DataScopeAssignment.SCOPE_ALL.equalsIgnoreCase(assignment.getScopeType()));
    }

    public Set<String> getAllowedBusinessLines(User user) {
        return effectiveAssignments(user).stream()
                .filter(assignment -> DataScopeAssignment.SCOPE_BUSINESS_LINE.equalsIgnoreCase(assignment.getScopeType()))
                .map(DataScopeAssignment::getScopeValue)
                .filter(StringUtils::hasText)
                .map(String::trim)
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    public List<DataScopeAssignment> effectiveAssignments(User user) {
        if (user == null) {
            return Collections.emptyList();
        }
        List<DataScopeAssignment> assignments = new ArrayList<>();
        if (user.getId() != null) {
            assignments.addAll(repository.findBySubjectTypeAndSubjectCodeAndEffect(
                    DataScopeAssignment.SUBJECT_USER,
                    String.valueOf(user.getId()),
                    DataScopeAssignment.EFFECT_ALLOW));
        }
        if (StringUtils.hasText(user.getRole())) {
            assignments.addAll(repository.findBySubjectTypeAndSubjectCodeInAndEffect(
                    DataScopeAssignment.SUBJECT_ROLE,
                    Collections.singleton(user.getRole().trim().toLowerCase()),
                    DataScopeAssignment.EFFECT_ALLOW));
        }
        return assignments;
    }

    public List<String> describeEffectiveScopes(User user) {
        return effectiveAssignments(user).stream()
                .map(assignment -> assignment.getSubjectType() + ":" + assignment.getSubjectCode()
                        + " " + assignment.getScopeType()
                        + (StringUtils.hasText(assignment.getScopeValue()) ? "=" + assignment.getScopeValue() : ""))
                .collect(Collectors.toList());
    }
}
