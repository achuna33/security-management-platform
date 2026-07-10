package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface EnvVariableRepository extends JpaRepository<EnvVariable, Long> {

    /** 按变量名精确查找 */
    Optional<EnvVariable> findByVarName(String varName);

    /** 按变量名或描述模糊搜索（分页） */
    Page<EnvVariable> findByVarNameContainingOrVarDescriptionContaining(
            String varName, String varDescription, Pageable pageable);

    /** 按启用状态查询（分页） */
    Page<EnvVariable> findByEnabled(boolean enabled, Pageable pageable);

    /** 判断变量名是否已存在 */
    boolean existsByVarName(String varName);

    /** 判断变量名是否已存在（排除指定ID） */
    boolean existsByVarNameAndIdNot(String varName, Long id);
}
