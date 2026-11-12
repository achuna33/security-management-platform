package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.EngineInstanceEvent;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;

public interface EngineInstanceEventRepository extends JpaRepository<EngineInstanceEvent, Long> {

    List<EngineInstanceEvent> findByOrderByOccurredAtDescIdDesc(Pageable pageable);

    List<EngineInstanceEvent> findByEngineCodeOrderByOccurredAtDescIdDesc(String engineCode, Pageable pageable);

    @Modifying
    @Query("delete from EngineInstanceEvent e where e.occurredAt < :cutoff")
    int deleteByOccurredAtBefore(@Param("cutoff") Instant cutoff);

    @Modifying
    @Query("delete from EngineInstanceEvent e where e.engineCode = :engineCode "
            + "and e.instanceKey = :instanceKey")
    int deleteByEngineCodeAndInstanceKey(@Param("engineCode") String engineCode,
                                         @Param("instanceKey") String instanceKey);
}
