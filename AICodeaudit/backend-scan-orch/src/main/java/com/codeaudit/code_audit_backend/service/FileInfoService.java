package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.FileInfo;

import java.util.List;
import java.util.Optional;

/**
 * 文件信息服务接口
 */
public interface FileInfoService {

    /**
     * 保存文件信息
     * @param fileInfo 文件信息
     * @return 保存后的文件信息
     */
    FileInfo saveFileInfo(FileInfo fileInfo);

    /**
     * 根据文件UUID查询文件信息
     * @param fileUuid 文件UUID
     * @return 文件信息
     */
    Optional<FileInfo> getFileInfoByUuid(String fileUuid);

    /**
     * 根据项目ID查询文件信息
     * @param projectId 项目ID
     * @return 文件信息
     */
    Optional<FileInfo> getFileInfoByProjectId(Long projectId);

    /**
     * 根据项目ID查询所有文件信息
     * @param projectId 项目ID
     * @return 文件信息列表
     */
    List<FileInfo> getFileInfosByProjectId(Long projectId);

    /**
     * 查询全部文件信息（上传根漂移自愈的启动迁移用，见 UploadRootStartupMigrator）
     * @return 文件信息列表
     */
    List<FileInfo> getAllFileInfos();

    /**
     * 根据文件UUID删除文件信息
     * @param fileUuid 文件UUID
     */
    void deleteFileInfoByUuid(String fileUuid);

    /**
     * 根据项目ID删除文件信息
     * @param projectId 项目ID
     */
    void deleteFileInfoByProjectId(Long projectId);
}