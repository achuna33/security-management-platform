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

    private static final String TYPE_BUSINESS_LINE = "business_line";
    private static final String LABEL = "业务线";

    @Autowired
    private BusinessLineRepository businessLineRepository;

    @Autowired
    private SystemRepository systemRepository;

    @Override
    public List<BusinessLine> getAll() {
        List<BusinessLine> lines = businessLineRepository.findAllByOrderBySortOrderAscNameAsc();
        for (BusinessLine line : lines) {
            enrich(line);
        }
        return lines;
    }

    @Override
    public BusinessLine getById(Long id) {
        BusinessLine line = businessLineRepository.findById(id).orElse(null);
        enrich(line);
        return line;
    }

    @Override
    public BusinessLine create(BusinessLine businessLine) {
        validateName(businessLine.getName(), null);
        applyDefaults(businessLine, businessLine);
        return enrich(businessLineRepository.save(businessLine));
    }

    @Override
    public BusinessLine update(Long id, BusinessLine businessLine) {
        BusinessLine existing = businessLineRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException(LABEL + "不存在，ID: " + id));
        validateName(businessLine.getName(), id);
        applyDefaults(existing, businessLine);
        return enrich(businessLineRepository.save(existing));
    }

    @Override
    public void delete(Long id) {
        if (!businessLineRepository.existsById(id)) {
            throw new IllegalArgumentException(LABEL + "不存在，ID: " + id);
        }
        long refCount = systemRepository.countByBusinessLineEntityId(id);
        if (refCount > 0) {
            throw new IllegalStateException("该" + LABEL + "下仍有 " + refCount + " 个系统，无法删除");
        }
        businessLineRepository.deleteById(id);
    }

    private void validateName(String name, Long excludeId) {
        if (!StringUtils.hasText(name)) {
            throw new IllegalArgumentException(LABEL + "名称不能为空");
        }
        String trimmed = name.trim();
        boolean duplicate = excludeId == null
                ? businessLineRepository.existsByName(trimmed)
                : businessLineRepository.existsByNameAndIdNot(trimmed, excludeId);
        if (duplicate) {
            throw new IllegalArgumentException(LABEL + "名称已存在: " + trimmed);
        }
    }

    private void applyDefaults(BusinessLine target, BusinessLine source) {
        target.setName(source.getName().trim());
        target.setType(TYPE_BUSINESS_LINE);
        target.setParentId(null);
        target.setDescription(source.getDescription());
        target.setSortOrder(source.getSortOrder() == null ? 0 : source.getSortOrder());
        target.setEnabled(source.getEnabled() == null ? Boolean.TRUE : source.getEnabled());
    }

    private BusinessLine enrich(BusinessLine line) {
        if (line == null) {
            return null;
        }
        line.setTypeLabel(LABEL);
        line.setParentName(null);
        Long id = line.getId();
        line.setSystemCount(id == null ? 0L : systemRepository.countByBusinessLineEntityId(id));
        if (!StringUtils.hasText(line.getType())) {
            line.setType(TYPE_BUSINESS_LINE);
        }
        if (line.getSortOrder() == null) {
            line.setSortOrder(0);
        }
        if (line.getEnabled() == null) {
            line.setEnabled(Boolean.TRUE);
        }
        return line;
    }
}
