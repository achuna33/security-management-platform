package com.audit.repository;

import com.audit.model.Permission;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface PermissionRepository extends JpaRepository<Permission, Long> {
    Optional<Permission> findFirstByCodeOrderByIdAsc(String code);

    List<Permission> findByCodeIn(Collection<String> codes);
}
