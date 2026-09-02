package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.SystemSetting;
import java.util.List;
import java.util.Map;

public interface SystemSettingService {
    /**
     * 获取所有系统设置
     * @return 系统设置列表
     */
    List<SystemSetting> getAllSettings();

    /**
     * 根据ID获取系统设置
     * @param id 设置ID
     * @return 系统设置对象
     */
    SystemSetting getSettingById(Long id);

    /**
     * 根据键名获取系统设置
     * @param settingKey 设置键名
     * @return 系统设置对象
     */
    SystemSetting getSettingByKey(String settingKey);

    /**
     * 根据类型获取系统设置
     * @param settingType 设置类型
     * @return 系统设置列表
     */
    List<SystemSetting> getSettingsByType(String settingType);

    /**
     * 创建系统设置
     * @param setting 系统设置对象
     * @return 创建的系统设置对象
     */
    SystemSetting createSetting(SystemSetting setting);

    /**
     * 更新系统设置
     * @param id 设置ID
     * @param setting 系统设置对象
     * @return 更新后的系统设置对象
     */
    SystemSetting updateSetting(Long id, SystemSetting setting);

    /**
     * 删除系统设置
     * @param id 设置ID
     */
    void deleteSetting(Long id);

    /**
     * 批量更新系统设置
     * @param settingsMap 设置键值对映射
     * @return 更新结果
     */
    Map<String, Boolean> batchUpdateSettings(Map<String, String> settingsMap);

    /**
     * 重置系统设置到默认值
     * @param settingType 设置类型（可选，为空则重置所有）
     * @return 重置结果
     */
    boolean resetSettingsToDefault(String settingType);

    /**
     * 获取系统设置的默认值
     * @param settingKey 设置键名
     * @return 默认值
     */
    String getDefaultSettingValue(String settingKey);
}