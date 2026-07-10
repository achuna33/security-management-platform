package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.BusinessLine;
import com.codeaudit.code_audit_backend.repository.BusinessLineRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import com.codeaudit.code_audit_backend.service.BusinessLineService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.List;

@Service
public class BusinessLineServiceImpl implements BusinessLineService {

    @Autowired
    private BusinessLineRepository businessLineRepository;

    @Autowired
    private SystemRepository systemRepository;

    @Override
    public List<BusinessLine> getAll() {
        return businessLineRepository.findAll();
    }

    @Override
    public BusinessLine getById(Long id) {
        return businessLineRepository.findById(id).orElse(null);
    }

    @Override
    public BusinessLine create(BusinessLine businessLine) {
        validateName(businessLine.getName(), null);
        businessLine.setName(businessLine.getName().trim());
        return businessLineRepository.save(businessLine);
    }

    @Override
    public BusinessLine update(Long id, BusinessLine businessLine) {
        BusinessLine existing = businessLineRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("业务线不存在，ID: " + id));
        validateName(businessLine.getName(), id);
        existing.setName(businessLine.getName().trim());
        existing.setDescription(businessLine.getDescription());
        return businessLineRepository.save(existing);
    }

    @Override
    public void delete(Long id) {
        if (!businessLineRepository.existsById(id)) {
            throw new IllegalArgumentException("业务线不存在，ID: " + id);
        }
        long refCount = systemRepository.countByBusinessLineEntityId(id);
        if (refCount > 0) {
            throw new IllegalStateException("该业务线已被 " + refCount + " 个系统引用，无法删除");
        }
        businessLineRepository.deleteById(id);
    }

    private void validateName(String name, Long excludeId) {
        if (!StringUtils.hasText(name)) {
            throw new IllegalArgumentException("业务线名称不能为空");
        }
        String trimmed = name.trim();
        boolean duplicate = excludeId == null
                ? businessLineRepository.existsByName(trimmed)
                : businessLineRepository.existsByNameAndIdNot(trimmed, excludeId);
        if (duplicate) {
            throw new IllegalArgumentException("业务线名称已存在: " + trimmed);
        }
    }
}
