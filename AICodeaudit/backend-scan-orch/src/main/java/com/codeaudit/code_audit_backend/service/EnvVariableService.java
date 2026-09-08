package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import java.util.List;
import java.util.Optional;

/**
 * 环境变量 Service 接口
 */
public interface EnvVariableService {

    /** 分页查询（支持关键字搜索） */
    Page<EnvVariable> findAll(String keyword, Pageable pageable);

    /** 查询所有启用的环境变量 */
    List<EnvVariable> findAllEnabled();

    /** 根据ID查询 */
    Optional<EnvVariable> findById(Long id);

    /** 根据变量名查询 */
    Optional<EnvVariable> findByVarName(String varName);

    /** 新增 */
    EnvVariable create(EnvVariable envVariable);

    /** 更新 */
    EnvVariable update(Long id, EnvVariable envVariable);

    /** 删除 */
    void delete(Long id);

    /** 切换启用状态 */
    EnvVariable toggleEnabled(Long id);

    /**
     * 根据变量名读取 LIST 类型环境变量，返回字符串列表。
     * 若变量不存在、未启用或类型不匹配则返回空列表。
     * varType = LIST：varValue 存储为 JSON 数组（["a","b","c"]）
     * varType = STRING：以逗号分隔作为兼容格式
     */
    List<String> getValueAsList(String varName);
}
