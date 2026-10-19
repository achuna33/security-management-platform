package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.EnvVariableService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Optional;

@Service
@Transactional
public class EnvVariableServiceImpl implements EnvVariableService {

    private final EnvVariableRepository envVariableRepository;

    @Autowired
    public EnvVariableServiceImpl(EnvVariableRepository envVariableRepository) {
        this.envVariableRepository = envVariableRepository;
    }

    @Override
    @Transactional(readOnly = true)
    public Page<EnvVariable> findAll(String keyword, Pageable pageable) {
        if (StringUtils.hasText(keyword)) {
            return envVariableRepository.findByVarNameContainingOrVarDescriptionContaining(
                    keyword, keyword, pageable);
        }
        return envVariableRepository.findAll(pageable);
    }

    @Override
    @Transactional(readOnly = true)
    public List<EnvVariable> findAllEnabled() {
        return envVariableRepository.findByEnabled(true, Pageable.unpaged()).getContent();
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<EnvVariable> findById(Long id) {
        return envVariableRepository.findById(id);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<EnvVariable> findByVarName(String varName) {
        return envVariableRepository.findByVarName(varName);
    }

    @Override
    public EnvVariable create(EnvVariable envVariable) {
        if (envVariableRepository.existsByVarName(envVariable.getVarName())) {
            throw new IllegalArgumentException("变量名已存在: " + envVariable.getVarName());
        }
        return envVariableRepository.save(envVariable);
    }

    @Override
    public EnvVariable update(Long id, EnvVariable envVariable) {
        EnvVariable existing = envVariableRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("环境变量不存在，ID: " + id));

        // 变量名变更时检查唯一性（排除自身）
        if (!existing.getVarName().equals(envVariable.getVarName())
                && envVariableRepository.existsByVarNameAndIdNot(envVariable.getVarName(), id)) {
            throw new IllegalArgumentException("变量名已存在: " + envVariable.getVarName());
        }

        existing.setVarName(envVariable.getVarName());
        existing.setVarDescription(envVariable.getVarDescription());
        // 读取端脱敏的占位符原样提交 = 不修改原值（否则保存会把占位文本写进库）
        existing.setVarValue(EnvVariable.MASKED_VALUE.equals(envVariable.getVarValue())
                ? existing.getVarValue() : envVariable.getVarValue());
        // 更新值类型（STRING / JSON / LIST），使用 StringUtils 兼容 Java 8
        if (StringUtils.hasText(envVariable.getVarType())) {
            existing.setVarType(envVariable.getVarType());
        }
        existing.setEnabled(envVariable.isEnabled());
        return envVariableRepository.save(existing);
    }

    @Override
    public void delete(Long id) {
        if (!envVariableRepository.existsById(id)) {
            throw new RuntimeException("环境变量不存在，ID: " + id);
        }
        envVariableRepository.deleteById(id);
    }

    @Override
    public EnvVariable toggleEnabled(Long id) {
        EnvVariable existing = envVariableRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("环境变量不存在，ID: " + id));
        existing.setEnabled(!existing.isEnabled());
        return envVariableRepository.save(existing);
    }

    @Override
    @Transactional(readOnly = true)
    public java.util.List<String> getValueAsList(String varName) {
        java.util.List<String> result = new java.util.ArrayList<>();
        try {
            java.util.Optional<EnvVariable> opt = envVariableRepository.findByVarName(varName);
            if (!opt.isPresent() || !opt.get().isEnabled()) return result;

            EnvVariable ev = opt.get();
            String value = ev.getVarValue();
            if (!StringUtils.hasText(value)) return result;

            String varType = StringUtils.hasText(ev.getVarType()) ? ev.getVarType().toUpperCase() : "STRING";

            switch (varType) {
                case "LIST":
                    // LIST 类型存储为 JSON 数组：["item1","item2"]
                    com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
                    String[] items = mapper.readValue(value.trim(), String[].class);
                    for (String item : items) {
                        if (StringUtils.hasText(item)) result.add(item.trim());
                    }
                    break;

                case "JSON":
                    // JSON 数组格式兼容读取
                    com.fasterxml.jackson.databind.ObjectMapper jsonMapper = new com.fasterxml.jackson.databind.ObjectMapper();
                    com.fasterxml.jackson.databind.JsonNode node = jsonMapper.readTree(value.trim());
                    if (node.isArray()) {
                        for (com.fasterxml.jackson.databind.JsonNode n : node) {
                            String s = n.asText();
                            if (StringUtils.hasText(s)) result.add(s.trim());
                        }
                    } else {
                        result.add(value.trim());
                    }
                    break;

                case "STRING":
                default:
                    // STRING 类型：兼容逗号、分号、换行分隔
                    for (String part : value.split("[,;\\r\\n]+")) {
                        String p = part.trim();
                        if (!p.isEmpty()) result.add(p);
                    }
                    break;
            }
        } catch (Exception e) {
            // 解析失败时返回已收集的部分结果或空列表
        }
        return result;
    }
}
