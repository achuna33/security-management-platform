package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.EngineInstallCommand;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface EngineInstallCommandRepository extends JpaRepository<EngineInstallCommand, Long> {

    Optional<EngineInstallCommand> findByToken(String token);

    /** 安装记录列表：最新在前，仅取近 N 条（记录页分页展示）。 */
    List<EngineInstallCommand> findTop200ByOrderByCreatedAtDesc();

    /** 找出可能绑定到某实例键的成功记录（engineCode + hostname:port 匹配，最新优先）。 */
    List<EngineInstallCommand> findTop5ByEngineCodeAndStatusOrderByCreatedAtDesc(String engineCode, String status);

    long countByStatusIn(Collection<String> statuses);
}
