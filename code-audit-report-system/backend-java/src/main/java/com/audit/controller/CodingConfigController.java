package com.audit.controller;

import com.audit.dto.CodingConfigDto;
import com.audit.service.CodingConfigService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@RestController
@RequestMapping("/api/system/coding-configs")
@CrossOrigin(origins = "*")
@PreAuthorize("hasRole('SUPER_ADMIN')")
public class CodingConfigController {
    
    private static final Logger logger = LoggerFactory.getLogger(CodingConfigController.class);
    
    @Autowired
    private CodingConfigService codingConfigService;
    
    // 获取所有配置
    @GetMapping
    public ResponseEntity<List<CodingConfigDto>> getAllConfigs() {
        logger.info("Received request to get all coding configs");
        List<CodingConfigDto> configs = codingConfigService.getAllConfigs();
        logger.info("Found {} coding configs", configs.size());
        return ResponseEntity.ok(configs);
    }
    
    // 获取当前配置（最新的配置）
    @GetMapping("/current")
    public ResponseEntity<CodingConfigDto> getCurrentConfig() {
        logger.info("Received request to get current coding config");
        CodingConfigDto config = codingConfigService.getCurrentConfig();
        return ResponseEntity.ok(config);
    }
    
    // 创建配置
    @PostMapping
    public ResponseEntity<CodingConfigDto> createConfig(@RequestBody CodingConfigDto configDto) {
        logger.info("Received request to create coding config: {}", configDto);
        CodingConfigDto createdConfig = codingConfigService.createConfig(configDto);
        return ResponseEntity.ok(createdConfig);
    }
    
    // 更新配置
    @PutMapping("/{id}")
    public ResponseEntity<CodingConfigDto> updateConfig(@PathVariable Long id, @RequestBody CodingConfigDto configDto) {
        logger.info("Received request to update coding config with id {}: {}", id, configDto);
        CodingConfigDto updatedConfig = codingConfigService.updateConfig(id, configDto);
        return ResponseEntity.ok(updatedConfig);
    }
    
    // 删除配置
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteConfig(@PathVariable Long id) {
        logger.info("Received request to delete coding config with id {}", id);
        codingConfigService.deleteConfig(id);
        return ResponseEntity.noContent().build();
    }
}
