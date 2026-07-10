package com.audit.repository;

import com.audit.model.Template;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface TemplateRepository extends JpaRepository<Template, Long> {
    List<Template> findByType(String type);
    Optional<Template> findByName(String name);
    Optional<Template> findByIsDefault(Boolean isDefault);
    Optional<Template> findByTypeAndIsDefault(String type, Boolean isDefault);
}