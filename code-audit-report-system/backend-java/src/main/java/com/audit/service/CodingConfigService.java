package com.audit.service;

import com.audit.dto.CodingConfigDto;
import com.audit.model.CodingConfig;
import com.audit.repository.CodingConfigRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

@Service
public class CodingConfigService {
    
    @Autowired
    private CodingConfigRepository codingConfigRepository;
    
    // 获取当前配置（最新的配置）
    public CodingConfigDto getCurrentConfig() {
        CodingConfig config = codingConfigRepository.findTopByOrderByUpdatedAtDesc();
        if (config == null) {
            return new CodingConfigDto(); // 返回空的配置对象
        }
        return convertToDto(config);
    }
    
    // 获取所有配置
    public List<CodingConfigDto> getAllConfigs() {
        return codingConfigRepository.findAll().stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
    }
    
    // 创建配置
    public CodingConfigDto createConfig(CodingConfigDto configDto) {
        CodingConfig config = new CodingConfig();
        config.setUsername(configDto.getUsername());
        config.setPassword(configDto.getPassword());
        CodingConfig savedConfig = codingConfigRepository.save(config);
        return convertToDto(savedConfig);
    }
    
    // 更新配置
    public CodingConfigDto updateConfig(Long id, CodingConfigDto configDto) {
        // 查找现有配置
        Optional<CodingConfig> optionalConfig = codingConfigRepository.findById(id);
        
        if (optionalConfig.isPresent()) {
            // 更新现有配置
            CodingConfig config = optionalConfig.get();
            config.setUsername(configDto.getUsername());
            config.setPassword(configDto.getPassword());
            CodingConfig updatedConfig = codingConfigRepository.save(config);
            return convertToDto(updatedConfig);
        } else {
            // 配置不存在，抛出异常或返回错误
            throw new RuntimeException("配置不存在");
        }
    }
    
    // 删除配置
    public void deleteConfig(Long id) {
        codingConfigRepository.deleteById(id);
    }
    
    // 将模型转换为DTO
    private CodingConfigDto convertToDto(CodingConfig config) {
        CodingConfigDto dto = new CodingConfigDto();
        dto.setId(config.getId());
        dto.setUsername(config.getUsername());
        dto.setPassword(config.getPassword());
        return dto;
    }
}