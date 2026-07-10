package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.MenuEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface MenuRepository extends JpaRepository<MenuEntity, Long> {
    Optional<MenuEntity> findByMenuKey(String menuKey);
    List<MenuEntity> findByEnabledTrueOrderBySortOrderAscIdAsc();
}
