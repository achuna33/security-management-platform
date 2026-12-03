package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.UsageEvent;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

/** 最小埋点事件（TODO-240）：目前只写不读（读数走 DBA / 运营侧）；保留 JpaRepository 以便后续按 (event_type, created_at) 聚合。 */
@Repository
public interface UsageEventRepository extends JpaRepository<UsageEvent, Long> {
}
