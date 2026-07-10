package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.utils.DifyClient;
import com.codeaudit.code_audit_backend.utils.DifyStreamClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class DifyConfig {

    private static final Logger log = LoggerFactory.getLogger(DifyConfig.class);
    private static final String DEFAULT_DIFY_API_KEY = "";
    private static final String DEFAULT_DIFY_API_URL = DifyEnvDefaults.LOCAL_DEV_CHAT_MESSAGES_URL;

    @Autowired
    private EnvVariableRepository envVariableRepository;

    private String getEnvVariableValue(String varName, String defaultValue) {
        try {
            EnvVariable envVar = envVariableRepository.findByVarName(varName).orElse(null);
            if (envVar != null && envVar.isEnabled()) {
                return envVar.getVarValue();
            }
        } catch (Exception e) {
            log.warn("Failed to get environment variable {}: {}", varName, e.getMessage());
        }
        return defaultValue;
    }

    @Bean
    public DifyClient difyClient() {
        return new DifyClient(
                () -> getEnvVariableValue("DIFY_API_KEY", DEFAULT_DIFY_API_KEY),
                () -> getEnvVariableValue("DIFY_API_URL", DEFAULT_DIFY_API_URL)
        );
    }

    @Bean
    public DifyStreamClient difyStreamClient() {
        return new DifyStreamClient(
                () -> getEnvVariableValue("DIFY_API_KEY", DEFAULT_DIFY_API_KEY),
                () -> getEnvVariableValue("DIFY_API_URL", DEFAULT_DIFY_API_URL)
        );
    }
}
