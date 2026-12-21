package com.audit.service;

import com.audit.dto.BusinessLineDto;
import com.audit.dto.BusinessLineOptionDto;
import com.audit.model.BusinessLine;
import com.audit.model.User;
import com.audit.repository.BusinessLineRepository;
import com.audit.repository.SystemRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class BusinessLineService {

    public static final String TYPE_BUSINESS_LINE = "business_line";
    public static final String TYPE_DEPARTMENT = "department";
    /** 界面统一展示：与随影·代码审计系统对齐为「战队」 */
    public static final String LABEL = "业务线";

    @Autowired
    private BusinessLineRepository businessLineRepository;

    @Autowired
    private SystemRepository systemRepository;

    @Autowired
    @org.springframework.context.annotation.Lazy
    private BusinessLineAccessService businessLineAccessService;

    public List<BusinessLineOptionDto> getSelectableBusinessLines(User user) {
        Set<String> allowed = null;
        if (user != null && !businessLineAccessService.hasAllAccess(user)) {
            allowed = new java.util.HashSet<>(businessLineAccessService.getEffectiveBusinessLinesList(user));
            if (allowed.isEmpty()) {
                return java.util.Collections.emptyList();
            }
        }
        final Set<String> allowedLines = allowed;
        return businessLineRepository.findAllByOrderBySortOrderAscNameAsc().stream()
                .filter(bl -> bl.getEnabled() == null || bl.getEnabled())
                .filter(bl -> allowedLines == null || allowedLines.contains(bl.getName()))
                .map(bl -> new BusinessLineOptionDto(bl.getId(), bl.getName()))
                .collect(Collectors.toList());
    }

    public BusinessLine requireEnabledBusinessLine(Long businessLineId) {
        BusinessLine bl = businessLineRepository.findById(businessLineId)
                .orElseThrow(() -> new IllegalArgumentException("所选" + LABEL + "不存在，请先在「" + LABEL + "管理」中维护"));
        if (bl.getEnabled() != null && !bl.getEnabled()) {
            throw new IllegalArgumentException("所选" + LABEL + "已停用");
        }
        return bl;
    }

    public BusinessLine requireEnabledBusinessLineByName(String name) {
        if (!StringUtils.hasText(name)) {
            throw new IllegalArgumentException("请选择归属" + LABEL);
        }
        BusinessLine bl = businessLineRepository.findByName(name.trim())
                .orElseThrow(() -> new IllegalArgumentException(
                        "归属" + LABEL + "「" + name.trim() + "」未在「" + LABEL + "管理」中登记，请先添加"));
        return requireEnabledBusinessLine(bl.getId());
    }

    /**
     * 按名称查找已启用战队；不存在则自动创建并启用。
     */
    @Transactional
    public BusinessLine findOrCreateEnabledByName(String name) {
        if (!StringUtils.hasText(name)) {
            throw new IllegalArgumentException("请选择归属" + LABEL);
        }
        String trimmed = name.trim();
        java.util.Optional<BusinessLine> existing = businessLineRepository.findByName(trimmed);
        if (existing.isPresent()) {
            return requireEnabledBusinessLine(existing.get().getId());
        }
        BusinessLine bl = new BusinessLine();
        bl.setName(trimmed);
        bl.setType(TYPE_BUSINESS_LINE);
        bl.setEnabled(true);
        bl.setSortOrder(0);
        bl.setDescription("导入时自动创建");
        bl.setCreatedAt(new Date());
        bl.setUpdatedAt(new Date());
        return businessLineRepository.save(bl);
    }

    public List<BusinessLineDto> getAll() {
        return businessLineRepository.findAllByOrderBySortOrderAscNameAsc().stream()
                .map(this::toDto)
                .collect(Collectors.toList());
    }

    public List<String> getEnabledBusinessLineNames() {
        return businessLineRepository.findAllByOrderBySortOrderAscNameAsc().stream()
                .filter(bl -> bl.getEnabled() == null || bl.getEnabled())
                .map(BusinessLine::getName)
                .collect(Collectors.toList());
    }

    public boolean existsByName(String name) {
        return StringUtils.hasText(name) && businessLineRepository.existsByName(name.trim());
    }

    @Transactional
    public BusinessLineDto create(BusinessLineDto dto) {
        validate(dto, null);
        BusinessLine entity = new BusinessLine();
        applyDto(entity, dto);
        entity.setCreatedAt(new Date());
        entity.setUpdatedAt(new Date());
        return toDto(businessLineRepository.save(entity));
    }

    @Transactional
    public BusinessLineDto update(Long id, BusinessLineDto dto) {
        BusinessLine entity = businessLineRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("记录不存在"));
        validate(dto, id);
        String oldName = entity.getName();
        applyDto(entity, dto);
        entity.setUpdatedAt(new Date());
        BusinessLine saved = businessLineRepository.save(entity);

        if (!oldName.equals(saved.getName())) {
            systemRepository.findByBusinessLineId(saved.getId()).forEach(s -> {
                s.setBusinessLine(saved.getName());
                systemRepository.save(s);
            });
        }
        return toDto(saved);
    }

    @Transactional
    public void delete(Long id) {
        BusinessLine entity = businessLineRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("记录不存在"));

        long systemCount = systemRepository.countByBusinessLineId(entity.getId());
        if (systemCount > 0) {
            throw new IllegalArgumentException("该" + LABEL + "下仍有 " + systemCount + " 个技术系统，无法删除");
        }
        businessLineRepository.delete(entity);
    }

    @Transactional
    public void seedFromSystems() {
        systemRepository.findDistinctBusinessLines().forEach(name -> {
            if (!businessLineRepository.existsByName(name)) {
                BusinessLine bl = new BusinessLine();
                bl.setName(name);
                bl.setType(TYPE_BUSINESS_LINE);
                bl.setEnabled(true);
                bl.setSortOrder(0);
                bl.setCreatedAt(new Date());
                bl.setUpdatedAt(new Date());
                businessLineRepository.save(bl);
            }
        });
        linkSystemsToBusinessLines();
    }

    @Transactional
    public void linkSystemsToBusinessLines() {
        systemRepository.findAll().forEach(system -> {
            if (system.getBusinessLineId() != null || !StringUtils.hasText(system.getBusinessLine())) {
                return;
            }
            businessLineRepository.findByName(system.getBusinessLine().trim()).ifPresent(bl -> {
                if (bl.getEnabled() == null || bl.getEnabled()) {
                    system.setBusinessLineId(bl.getId());
                    systemRepository.save(system);
                }
            });
        });
    }

    private void validate(BusinessLineDto dto, Long excludeId) {
        if (dto == null || !StringUtils.hasText(dto.getName())) {
            throw new IllegalArgumentException("名称不能为空");
        }
        String type = StringUtils.hasText(dto.getType()) ? dto.getType() : TYPE_BUSINESS_LINE;
        if (!TYPE_BUSINESS_LINE.equals(type) && !TYPE_DEPARTMENT.equals(type)) {
            throw new IllegalArgumentException("类型无效");
        }
        dto.setType(TYPE_BUSINESS_LINE);
        dto.setParentId(null);
        businessLineRepository.findByName(dto.getName().trim()).ifPresent(existing -> {
            if (excludeId == null || !existing.getId().equals(excludeId)) {
                throw new IllegalArgumentException("名称已存在：" + dto.getName());
            }
        });
    }

    private void applyDto(BusinessLine entity, BusinessLineDto dto) {
        entity.setName(dto.getName().trim());
        entity.setType(TYPE_BUSINESS_LINE);
        entity.setParentId(null);
        entity.setDescription(dto.getDescription());
        entity.setSortOrder(dto.getSortOrder() != null ? dto.getSortOrder() : 0);
        entity.setEnabled(dto.getEnabled() != null ? dto.getEnabled() : true);
    }

    private BusinessLineDto toDto(BusinessLine entity) {
        String parentName = null;
        if (entity.getParentId() != null) {
            parentName = businessLineRepository.findById(entity.getParentId())
                    .map(BusinessLine::getName)
                    .orElse(null);
        }
        long systemCount = systemRepository.countByBusinessLineId(entity.getId());
        return new BusinessLineDto(
                entity.getId(),
                entity.getName(),
                entity.getType(),
                LABEL,
                entity.getParentId(),
                parentName,
                entity.getDescription(),
                entity.getSortOrder(),
                entity.getEnabled(),
                systemCount);
    }
}
