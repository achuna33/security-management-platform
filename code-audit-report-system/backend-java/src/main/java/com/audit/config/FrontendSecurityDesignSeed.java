package com.audit.config;

import com.audit.model.FrontendSecurityDesign;
import com.audit.repository.FrontendSecurityDesignRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.util.List;

@Component
public class FrontendSecurityDesignSeed implements CommandLineRunner {
    private static final Logger logger = LoggerFactory.getLogger(FrontendSecurityDesignSeed.class);
    private static final String GUIDE_RESOURCE = "frontend-security-designs.json";

    private final FrontendSecurityDesignRepository repository;
    private final ObjectMapper objectMapper;

    public FrontendSecurityDesignSeed(
            FrontendSecurityDesignRepository repository,
            ObjectMapper objectMapper) {
        this.repository = repository;
        this.objectMapper = objectMapper;
    }

    @Override
    public void run(String... args) {
        if (repository.count() > 0) {
            logger.info("Frontend security design data already exists, skipping initialization");
            return;
        }

        ClassPathResource resource = new ClassPathResource(GUIDE_RESOURCE);
        if (!resource.exists()) {
            throw new IllegalStateException("Frontend security design guide not found: " + GUIDE_RESOURCE);
        }

        try (InputStream inputStream = resource.getInputStream()) {
            List<FrontendSecurityDesign> designs = objectMapper.readValue(
                    inputStream, new TypeReference<List<FrontendSecurityDesign>>() {});
            if (designs.isEmpty()) {
                throw new IllegalStateException("Frontend security design guide is empty");
            }
            repository.saveAll(designs);
            logger.info("Initialized {} frontend security design entries", designs.size());
        } catch (Exception e) {
            logger.error("Unable to initialize frontend security designs", e);
            throw new IllegalStateException("前端安全设计指南初始化失败", e);
        }
    }
}
