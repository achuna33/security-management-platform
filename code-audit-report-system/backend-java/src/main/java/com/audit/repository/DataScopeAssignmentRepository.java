package com.audit.repository;

import com.audit.model.DataScopeAssignment;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;

@Repository
public interface DataScopeAssignmentRepository extends JpaRepository<DataScopeAssignment, Long> {
    List<DataScopeAssignment> findBySubjectTypeAndSubjectCodeAndEffect(
            String subjectType, String subjectCode, String effect);

    List<DataScopeAssignment> findBySubjectTypeAndSubjectCodeInAndEffect(
            String subjectType, Collection<String> subjectCodes, String effect);
}
