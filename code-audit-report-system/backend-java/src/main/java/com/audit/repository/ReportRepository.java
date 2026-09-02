package com.audit.repository;

import com.audit.model.Report;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface ReportRepository extends JpaRepository<Report, Long> {
    List<Report> findByAuditor(String auditor);
    List<Report> findByProjectName(String projectName);
    List<Report> findByStatus(String status);
    List<Report> findBySeverity(String severity);
    Optional<Report> findByName(String name);
}
