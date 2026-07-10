package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.System;
import java.util.List;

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
}
