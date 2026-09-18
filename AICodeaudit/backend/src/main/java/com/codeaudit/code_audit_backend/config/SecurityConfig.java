package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.engine.EngineHeartbeatPaths;
import com.codeaudit.code_audit_backend.security.CiTokenAuthenticationFilter;
import com.codeaudit.code_audit_backend.security.EngineHeartbeatTokenFilter;
import com.codeaudit.code_audit_backend.security.JwtAuthenticationFilter;
import com.codeaudit.code_audit_backend.security.LicenseEnforcementFilter;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.http.HttpMethod;

@Configuration
@EnableWebSecurity
@EnableGlobalMethodSecurity(prePostEnabled = true)
public class SecurityConfig extends WebSecurityConfigurerAdapter {
    @Autowired
    private JwtAuthenticationFilter jwtAuthenticationFilter;

    @Autowired
    private LicenseEnforcementFilter licenseEnforcementFilter;

    @Autowired
    private CiTokenAuthenticationFilter ciTokenAuthenticationFilter;

    @Autowired
    private EngineHeartbeatTokenFilter engineHeartbeatTokenFilter;

    @Override
    protected void configure(HttpSecurity http) throws Exception {
        // 禁用CSRF保护，适合API服务
        http.csrf().disable();
        
        // 禁用session，使用无状态认证
        http.sessionManagement().sessionCreationPolicy(SessionCreationPolicy.STATELESS);
        
        // 配置安全规则
        http.authorizeRequests()
            // 允许OPTIONS请求
            .antMatchers(HttpMethod.OPTIONS, "/**").permitAll()
            .antMatchers("/api/auth/**").permitAll()
            .antMatchers(HttpMethod.GET, "/api/license/status").permitAll()
            .antMatchers(HttpMethod.GET, "/api/system/ui-config").permitAll()
            .antMatchers(HttpMethod.GET, "/api/system/ui-icon").permitAll()
            .antMatchers(HttpMethod.POST, "/api/license/upload").permitAll()
            .antMatchers("/api/integrations/vuln-ops/systems/**").permitAll()
            // 按漏洞编号查询污点追踪明细：对外只读接口，免 token
            .antMatchers(HttpMethod.GET, "/api/taint-trace/vuln/**").permitAll()
            // 微服务改造 M0：可观测端点。health 供容器探活；prometheus 供内网监控抓取
            //（仅 compose/K8s 内网可达；对外 token 化留待集群方案 §6.3 安全基线一并收口）
            .antMatchers(HttpMethod.GET, "/actuator/health", "/actuator/health/**",
                    "/actuator/info", "/actuator/prometheus").permitAll()
            .antMatchers(HttpMethod.POST, EngineHeartbeatPaths.INGEST).permitAll()
            .antMatchers(HttpMethod.GET, "/api/rbac/roles").authenticated()
            .antMatchers(HttpMethod.GET, "/api/rbac/me").authenticated()
            .antMatchers("/api/rbac/**").hasAnyAuthority("ROLE_SUPER_ADMIN", "perm:role:assign")
            .anyRequest().authenticated();

        // CI Token → JWT → UsernamePasswordAuthenticationFilter；License 在最前
        http.addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);
        http.addFilterBefore(ciTokenAuthenticationFilter, JwtAuthenticationFilter.class);
        http.addFilterBefore(licenseEnforcementFilter, CiTokenAuthenticationFilter.class);
        http.addFilterBefore(engineHeartbeatTokenFilter, LicenseEnforcementFilter.class);
    }
    
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
