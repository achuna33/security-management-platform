package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.SystemSetting;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface SystemSettingRepository extends JpaRepository<SystemSetting, Long> {

    /**
     * 根据设置键名查询设置
     * @param settingKey 设置键名
     * @return 系统设置对象
     */
    Optional<SystemSetting> findBySettingKey(String settingKey);

    /**
     * 根据设置类型查询设置列表
     * @param settingType 设置类型
     * @return 系统设置列表
     */
    List<SystemSetting> findBySettingType(String settingType);

    /**
     * 根据启用状态查询设置列表
     * @param enabled 是否启用
     * @return 系统设置列表
     */
    List<SystemSetting> findByEnabled(boolean enabled);

    /**
     * 根据设置类型和启用状态查询设置列表
     * @param settingType 设置类型
     * @param enabled 是否启用
     * @return 系统设置列表
     */
    List<SystemSetting> findBySettingTypeAndEnabled(String settingType, boolean enabled);
}