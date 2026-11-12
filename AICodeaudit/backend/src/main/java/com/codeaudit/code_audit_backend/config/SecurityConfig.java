package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.engine.EngineHeartbeatPaths;
import com.codeaudit.code_audit_backend.engine.install.EngineInstallPaths;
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
            // 污点追踪明细 /api/taint-trace/** 需登录：漏洞编号顺序可枚举，
            // 免 token 会暴露全平台漏洞链与源码位置，不再对外只读
            // 微服务改造 M0：可观测端点。health 供容器探活；prometheus 供内网监控抓取
            //（仅 compose/K8s 内网可达；对外 token 化留待集群方案 §6.3 安全基线一并收口）
            .antMatchers(HttpMethod.GET, "/actuator/health", "/actuator/health/**",
                    "/actuator/info", "/actuator/prometheus").permitAll()
            .antMatchers(HttpMethod.POST, EngineHeartbeatPaths.INGEST).permitAll()
            // 引擎安装命令 Agent 端点：鉴权 = 路径中的一次性 token（控制器内
            // resolveActive 校验存在/有效期/终态），与心跳同属 /internal 面。
            // 尾斜杠变体会因路径变量匹配失败自然 404，无绕过面（对照心跳
            // EngineHeartbeatPaths 的尾斜杠教训：本组端点校验在控制器而非 filter）。
            .antMatchers(HttpMethod.GET, EngineInstallPaths.PREFIX + "/**").permitAll()
            .antMatchers(HttpMethod.POST, EngineInstallPaths.PREFIX + "/**").permitAll()
            // ── P0 授权面集中收口（2026-10 专家复审整改）───────────────────────────
            // 方法级 @PreAuthorize 覆盖之外的 URL 层最低角色：48 个零注解 Controller 的
            // 主要风险面在此兜底。CI token 端点（scan-tasks/audit-tasks/export/gate）
            // 走 CiTokenAuthorizationSupport 的 scope+项目作用域授权，不在此列；
            // 业务流（创建项目/扫描触发/聊天 SSE/批量扫描）保持登录即可。
            // 1) 任意 Cypher 透传与图写入:仅 SUPER_ADMIN(读图业务端点保持登录即可)
            .antMatchers(HttpMethod.POST, "/api/neo4j/execute-query")
                    .hasAnyAuthority("ROLE_SUPER_ADMIN")
            .antMatchers(HttpMethod.GET, "/api/neo4j/save-method-call-graph")
                    .hasAnyAuthority("ROLE_SUPER_ADMIN")
            // 2) 系统资产与规则管理(写):ADMIN+;批量扫描是业务流,先行放行
            .antMatchers("/api/systems/batch-scan", "/api/systems/batch-scan/**").authenticated()
            .antMatchers(HttpMethod.POST, "/api/systems/**", "/api/sast-rules/**",
                            "/api/repositories/**", "/api/codeql-rules/**",
                            "/api/component-ignore-rules/**")
                    .hasAnyAuthority("ROLE_SUPER_ADMIN", "ROLE_ADMIN")
            .antMatchers(HttpMethod.PUT, "/api/systems/**", "/api/sast-rules/**",
                            "/api/repositories/**", "/api/codeql-rules/**",
                            "/api/component-ignore-rules/**")
                    .hasAnyAuthority("ROLE_SUPER_ADMIN", "ROLE_ADMIN")
            // 3) 项目破坏性/配置变更操作:ADMIN+(创建项目保持登录即可)
            .antMatchers(HttpMethod.DELETE, "/api/projects/**", "/api/systems/**",
                            "/api/sast-rules/**", "/api/repositories/**", "/api/codeql-rules/**",
                            "/api/component-ignore-rules/**")
                    .hasAnyAuthority("ROLE_SUPER_ADMIN", "ROLE_ADMIN")
            .antMatchers(HttpMethod.PUT, "/api/projects/**")
                    .hasAnyAuthority("ROLE_SUPER_ADMIN", "ROLE_ADMIN")
            // ── 收口结束 ──────────────────────────────────────────────────────
            // 4) 离线引擎实例记录清理（破坏性：连事件一并删除）：ADMIN+
            .antMatchers(HttpMethod.POST, "/api/system-monitor/engines/instances/cleanup")
                    .hasAnyAuthority("ROLE_SUPER_ADMIN", "ROLE_ADMIN")
            // 安装命令撤销/生成属系统资产变更：ADMIN+（查询/预览保持登录即可）
            .antMatchers(HttpMethod.POST, "/api/system-monitor/engines/install-commands")
                    .hasAnyAuthority("ROLE_SUPER_ADMIN", "ROLE_ADMIN")
            .antMatchers(HttpMethod.DELETE, "/api/system-monitor/engines/install-commands/**")
                    .hasAnyAuthority("ROLE_SUPER_ADMIN", "ROLE_ADMIN")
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
