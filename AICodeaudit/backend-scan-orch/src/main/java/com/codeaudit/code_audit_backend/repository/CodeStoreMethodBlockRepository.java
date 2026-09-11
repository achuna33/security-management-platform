package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.List;

@Repository
public interface CodeStoreMethodBlockRepository extends JpaRepository<CodeStoreMethodBlock, Long> {

    /** 点名查询:当前归档版本内按签名哈希集合命中(canonical/variant 同哈希并存)。 */
    List<CodeStoreMethodBlock> findByProjectIdAndFileUuidAndSignatureHashIn(
            Long projectId, String fileUuid, Collection<String> signatureHashes);

    /** GC 引用集:项目当前版本全部方法块行。 */
    List<CodeStoreMethodBlock> findByProjectIdAndFileUuid(Long projectId, String fileUuid);

    List<CodeStoreMethodBlock> findByProjectIdAndFileUuidAndEntryPath(
            Long projectId, String fileUuid, String entryPath);

    @Modifying
    @Transactional
    void deleteByProjectIdAndFileUuidAndEntryPath(Long projectId, String fileUuid, String entryPath);

    @Modifying
    @Transactional
    void deleteByProjectIdAndFileUuidNotIn(Long projectId, Collection<String> keepFileUuids);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}
