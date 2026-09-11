package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface CodeStoreSourceFileRepository extends JpaRepository<CodeStoreSourceFile, Long> {

    Optional<CodeStoreSourceFile> findByProjectIdAndFileUuidAndPath(Long projectId, String fileUuid, String path);

    /** GC 引用集:项目全部文件行(跨版本窗口)。 */
    List<CodeStoreSourceFile> findByProjectId(Long projectId);

    List<CodeStoreSourceFile> findByProjectIdAndFileUuid(Long projectId, String fileUuid);

    List<CodeStoreSourceFile> findByProjectIdAndFileUuidAndPathStartingWith(Long projectId, String fileUuid, String prefix);

    /** 版本 GC:fileUuid 按最近更新时间倒序(返回 [fileUuid, maxUpdatedAt])。 */
    @Query("select s.fileUuid, max(s.updatedAt) from CodeStoreSourceFile s where s.projectId = :projectId "
            + "group by s.fileUuid order by max(s.updatedAt) desc")
    List<Object[]> findRecentFileUuids(@Param("projectId") Long projectId);

    /** 版本 GC:删除超出保留窗口的旧 fileUuid 行。 */
    @Modifying
    @Transactional
    void deleteByProjectIdAndFileUuidNotIn(@Param("projectId") Long projectId,
                                           @Param("keepFileUuids") Collection<String> keepFileUuids);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}
