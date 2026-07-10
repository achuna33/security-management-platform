package com.audit.service;

import com.audit.model.User;
import com.audit.model.UserBusinessLineOverride;
import com.audit.repository.UserBusinessLineOverrideRepository;
import com.audit.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class UserBusinessLineService {

    @Autowired
    private UserBusinessLineOverrideRepository assignmentRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private BusinessLineAccessService businessLineAccessService;

    @Autowired
    private BusinessLineService businessLineService;

    public List<String> getBusinessLinesForUser(Long userId) {
        return assignmentRepository.findByUserId(userId).stream()
                .map(UserBusinessLineOverride::getBusinessLine)
                .collect(Collectors.toList());
    }

    @Transactional
    public List<String> replaceUserBusinessLines(Long userId, List<String> businessLines) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + userId));
        assignmentRepository.deleteByUserId(userId);

        if (businessLines != null) {
            Set<String> uniqueLines = new LinkedHashSet<>();
            for (String line : businessLines) {
                if (line != null && !line.trim().isEmpty()) {
                    uniqueLines.add(line.trim());
                }
            }
            for (String line : uniqueLines) {
                businessLineService.requireEnabledBusinessLineByName(line);
                UserBusinessLineOverride assignment = new UserBusinessLineOverride();
                assignment.setUser(user);
                assignment.setBusinessLine(line);
                assignment.setOverrideType(UserBusinessLineOverride.GRANT);
                assignment.setCreatedAt(new Date());
                assignmentRepository.save(assignment);
            }
        }
        return getBusinessLinesForUser(userId);
    }
}
