package com.audit.service;

import com.audit.model.Requirement;
import com.audit.model.User;
import java.util.List;
import java.util.Optional;

public interface RequirementService {
    List<Requirement> getAllRequirements();
    List<Requirement> getAllRequirementsForUser(User user);
    List<Requirement> searchRequirementsForUser(User user, String businessLine, String systemName, String status, String result);
    void assertRequirementAccessible(User user, Long requirementId);
    Optional<Requirement> getRequirementById(Long id);
    Requirement createRequirement(Requirement requirement);
    Requirement updateRequirement(Long id, Requirement requirementDetails);
    void deleteRequirement(Long id);
    
    // 搜索相关方法
    // 根据业务线和系统名称搜索需求
    List<Requirement> searchRequirements(String businessLine, String systemName, String status, String result);
    List<Requirement> searchByBusinessLine(String businessLine);
    List<Requirement> searchBySystemName(String systemName);

}