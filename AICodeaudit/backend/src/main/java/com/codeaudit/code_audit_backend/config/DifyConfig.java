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
import org.springframework.core.env.Environment;

@Configuration
public class DifyConfig {

    private static final Logger log = LoggerFactory.getLogger(DifyConfig.class);
    private static final String DEFAULT_DIFY_API_KEY = "";
    private static final String DEFAULT_DIFY_API_URL = DifyEnvDefaults.LOCAL_DEV_CHAT_MESSAGES_URL;

    @Autowired
    private EnvVariableRepository envVariableRepository;

    @Autowired
    private Environment environment;

    private String getEnvVariableValue(String varName, String defaultValue) {
        String value = DifyRuntimeConfig.readValue(environment, envVariableRepository, varName, defaultValue);
        if (defaultValue != null && defaultValue.equals(value)) {
            return value;
        }
        return value;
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
