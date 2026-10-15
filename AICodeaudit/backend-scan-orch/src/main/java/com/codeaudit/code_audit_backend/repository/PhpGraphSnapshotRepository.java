package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.PhpGraphSnapshot;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface PhpGraphSnapshotRepository extends JpaRepository<PhpGraphSnapshot, Long> {
    Optional<PhpGraphSnapshot> findByProjectIdAndBuildId(Long projectId, String buildId);

    /** 图治理：全部快照归属的项目（裁剪范围枚举）。 */
    @Query("SELECT DISTINCT s.projectId FROM PhpGraphSnapshot s")
    List<Long> findDistinctProjectIds();

    /** 图治理：按拍摄时间倒序列出项目快照，服务层据此计算保留集。 */
    List<PhpGraphSnapshot> findByProjectIdOrderByCreatedAtDesc(Long projectId);

    /** 图治理：整项目快照清空（冷图驱逐时图已删，快照一并回收）。 */
    void deleteByProjectId(Long projectId);
}
