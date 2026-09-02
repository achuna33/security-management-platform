package com.audit.service;

import com.audit.dto.VulnTagDto;
import com.audit.model.User;
import com.audit.model.VulnTag;
import com.audit.repository.VulnTagRepository;
import com.audit.util.VulnerabilityAuthorization;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class VulnTagService {

    private static final int MAX_NAME_LENGTH = 64;
    private static final Set<String> ALLOWED_COLORS = new HashSet<>();

    static {
        ALLOWED_COLORS.add("magenta");
        ALLOWED_COLORS.add("red");
        ALLOWED_COLORS.add("volcano");
        ALLOWED_COLORS.add("orange");
        ALLOWED_COLORS.add("gold");
        ALLOWED_COLORS.add("lime");
        ALLOWED_COLORS.add("green");
        ALLOWED_COLORS.add("cyan");
        ALLOWED_COLORS.add("blue");
        ALLOWED_COLORS.add("geekblue");
        ALLOWED_COLORS.add("purple");
        ALLOWED_COLORS.add("default");
    }

    @Autowired
    private VulnTagRepository vulnTagRepository;

    public List<VulnTagDto> getAll() {
        return vulnTagRepository.findAllByOrderBySortOrderAscNameAsc().stream()
                .map(this::toDto)
                .collect(Collectors.toList());
    }

    public List<VulnTagDto> getEnabled() {
        return vulnTagRepository.findAllByOrderBySortOrderAscNameAsc().stream()
                .filter(tag -> tag.getEnabled() == null || tag.getEnabled())
                .map(this::toDto)
                .collect(Collectors.toList());
    }

    public Set<VulnTag> resolveEnabledTags(List<Long> tagIds) {
        if (tagIds == null || tagIds.isEmpty()) {
            return new HashSet<>();
        }
        List<Long> distinctIds = tagIds.stream()
                .filter(id -> id != null && id > 0)
                .distinct()
                .collect(Collectors.toList());
        if (distinctIds.isEmpty()) {
            return new HashSet<>();
        }
        List<VulnTag> found = vulnTagRepository.findByIdIn(distinctIds);
        if (found.size() != distinctIds.size()) {
            throw new IllegalArgumentException("存在无效的标签，请刷新后重试");
        }
        return new HashSet<>(found);
    }

    @Transactional
    public VulnTagDto create(VulnTagDto dto, User user) {
        VulnerabilityAuthorization.assertCanManageVulnerabilities(user);
        validate(dto, null);
        VulnTag entity = new VulnTag();
        applyDto(entity, dto);
        entity.setCreatedAt(new Date());
        entity.setUpdatedAt(new Date());
        return toDto(vulnTagRepository.save(entity));
    }

    @Transactional
    public VulnTagDto update(Long id, VulnTagDto dto, User user) {
        VulnerabilityAuthorization.assertCanManageVulnerabilities(user);
        VulnTag entity = vulnTagRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("标签不存在"));
        validate(dto, id);
        applyDto(entity, dto);
        entity.setUpdatedAt(new Date());
        return toDto(vulnTagRepository.save(entity));
    }

    @Transactional
    public void delete(Long id, User user) {
        VulnerabilityAuthorization.assertCanManageVulnerabilities(user);
        VulnTag entity = vulnTagRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("标签不存在"));
        long usage = vulnTagRepository.countUsages(id);
        if (usage > 0) {
            throw new IllegalArgumentException("该标签仍被 " + usage + " 个漏洞使用，无法删除，可改为停用");
        }
        vulnTagRepository.delete(entity);
    }

    private void validate(VulnTagDto dto, Long excludeId) {
        if (dto == null || !StringUtils.hasText(dto.getName())) {
            throw new IllegalArgumentException("标签名称不能为空");
        }
        String name = dto.getName().trim();
        if (name.length() > MAX_NAME_LENGTH) {
            throw new IllegalArgumentException("标签名称不能超过 " + MAX_NAME_LENGTH + " 个字符");
        }
        vulnTagRepository.findByName(name).ifPresent(existing -> {
            if (excludeId == null || !existing.getId().equals(excludeId)) {
                throw new IllegalArgumentException("标签名称已存在：" + name);
            }
        });
        if (StringUtils.hasText(dto.getColor()) && !ALLOWED_COLORS.contains(dto.getColor().trim())) {
            throw new IllegalArgumentException("标签颜色无效");
        }
    }

    private void applyDto(VulnTag entity, VulnTagDto dto) {
        entity.setName(dto.getName().trim());
        String color = StringUtils.hasText(dto.getColor()) ? dto.getColor().trim() : "blue";
        entity.setColor(color);
        entity.setDescription(StringUtils.hasText(dto.getDescription()) ? dto.getDescription().trim() : null);
        entity.setSortOrder(dto.getSortOrder() != null ? dto.getSortOrder() : 0);
        entity.setEnabled(dto.getEnabled() != null ? dto.getEnabled() : true);
    }

    private VulnTagDto toDto(VulnTag entity) {
        return new VulnTagDto(
                entity.getId(),
                entity.getName(),
                entity.getColor(),
                entity.getDescription(),
                entity.getSortOrder(),
                entity.getEnabled(),
                vulnTagRepository.countUsages(entity.getId()));
    }
}
