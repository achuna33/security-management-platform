package com.acme.mall.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.List;

/**
 * 平台账号体系配置：角色门槛区域、口令散列器。
 */
@Configuration
public class SecurityConfig {

    /**
     * 运营后台保护区域。订单老后台早期只开放单层操作路径，区域规则沿用当时的单层通配。
     */
    private final List<String> areaPatterns;

    public SecurityConfig(@Value("${mall.console.area-patterns}") List<String> areaPatterns) {
        this.areaPatterns = areaPatterns;
    }

    public List<String> getAreaPatterns() {
        return areaPatterns;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
