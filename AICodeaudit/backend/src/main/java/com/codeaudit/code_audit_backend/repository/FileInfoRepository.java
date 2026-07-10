package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.FileInfo;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

/**
 * 文件信息Repository
 */
@Repository
public interface FileInfoRepository extends JpaRepository<FileInfo, Long> {

    /**
     * 根据文件UUID查询文件信息
     * @param fileUuid 文件UUID
     * @return 文件信息
     */
    Optional<FileInfo> findByFileUuid(String fileUuid);

    /**
     * 根据项目ID查询文件信息
     * @param projectId 项目ID
     * @return 文件信息
     */
    Optional<FileInfo> findByProjectId(Long projectId);

    /**
     * 根据项目ID查询所有文件信息
     * @param projectId 项目ID
     * @return 文件信息列表
     */
    List<FileInfo> findAllByProjectId(Long projectId);

    /**
     * 根据文件UUID删除文件信息
     * @param fileUuid 文件UUID
     */
    @Modifying
    @Transactional
    void deleteByFileUuid(String fileUuid);

    /**
     * 根据项目ID删除该项目下所有文件信息记录
     */
    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}