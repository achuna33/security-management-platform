package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.repository.FileInfoRepository;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import com.codeaudit.code_audit_backend.utils.FileSystemUtils;
import org.springframework.util.StringUtils;

import java.nio.file.Paths;
import java.util.List;
import java.util.Optional;

/**
 * 文件信息服务实现类
 */
@Service
public class FileInfoServiceImpl implements FileInfoService {

    private static final Logger log = LoggerFactory.getLogger(FileInfoServiceImpl.class);

    private final FileInfoRepository fileInfoRepository;

    @Autowired
    public FileInfoServiceImpl(FileInfoRepository fileInfoRepository) {
        this.fileInfoRepository = fileInfoRepository;
    }

    @Override
    public FileInfo saveFileInfo(FileInfo fileInfo) {
        log.debug("保存文件信息: uuid={} projectId={}", fileInfo.getFileUuid(), fileInfo.getProjectId());
        return fileInfoRepository.save(fileInfo);
    }

    @Override
    public Optional<FileInfo> getFileInfoByUuid(String fileUuid) {
        log.debug("根据UUID查询文件信息: {}", fileUuid);
        return fileInfoRepository.findByFileUuid(fileUuid);
    }

    @Override
    public Optional<FileInfo> getFileInfoByProjectId(Long projectId) {
        log.debug("根据项目ID查询文件信息: {}", projectId);
        return fileInfoRepository.findByProjectId(projectId);
    }

    @Override
    public List<FileInfo> getFileInfosByProjectId(Long projectId) {
        log.debug("根据项目ID查询所有文件信息: {}", projectId);
        return fileInfoRepository.findAllByProjectId(projectId);
    }

    @Override
    public List<FileInfo> getAllFileInfos() {
        return fileInfoRepository.findAll();
    }

    @Override
    public void deleteFileInfoByUuid(String fileUuid) {
        log.debug("根据UUID删除文件信息: {}", fileUuid);
        fileInfoRepository.findByFileUuid(fileUuid).ifPresent(fileInfo -> {
            deletePhysicalAtPath(fileInfo.getFilePath());
            fileInfoRepository.deleteByFileUuid(fileUuid);
        });
    }

    @Override
    public void deleteFileInfoByProjectId(Long projectId) {
        List<FileInfo> fileInfos = fileInfoRepository.findAllByProjectId(projectId);
        for (FileInfo fileInfo : fileInfos) {
            deletePhysicalAtPath(fileInfo.getFilePath());
        }
        // 已加载到持久化上下文的实体用 deleteAll，避免再走 bulk deleteByProjectId 导致 StaleState
        if (!fileInfos.isEmpty()) {
            fileInfoRepository.deleteAll(fileInfos);
        }
    }

    private void deletePhysicalAtPath(String filePathStr) {
        if (!StringUtils.hasText(filePathStr)) {
            return;
        }
        FileSystemUtils.deleteRecursively(Paths.get(filePathStr));
    }
}
