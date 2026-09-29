package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.BatchSystemDeleteResponse;
import com.codeaudit.code_audit_backend.entity.System;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.util.List;
import java.util.Map;

public interface SystemService {
    /**
     * 获取所有系统
     * @return 系统列表
     */
    List<System> getAllSystems();

    /**
     * 根据ID获取系统
     * @param id 系统ID
     * @return 系统对象
     */
    System getSystemById(Long id);

    /**
     * 创建系统
     * @param system 系统对象
     * @return 创建的系统对象
     */
    System createSystem(System system);

    /**
     * 更新系统
     * @param id 系统ID
     * @param system 系统对象
     * @return 更新后的系统对象
     */
    System updateSystem(Long id, System system);

    /**
     * 删除系统
     * @param id 系统ID
     */
    void deleteSystem(Long id);

    /**
     * 批量删除系统：逐系统级联删除（项目、漏洞、审计记录等），单个失败不影响其余系统
     * @param systemIds 系统ID列表
     * @return 逐系统删除结果
     */
    BatchSystemDeleteResponse deleteSystems(List<Long> systemIds);

    /**
     * 构建系统导入 Excel 模板
     */
    byte[] buildImportTemplate() throws IOException;

    /**
     * 从 Excel 批量导入系统
     */
    Map<String, Object> importSystems(MultipartFile file) throws IOException;
}
