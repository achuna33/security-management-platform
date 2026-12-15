package com.codeaudit.code_audit_backend;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.annotation.EnableScheduling;

import com.codeaudit.code_audit_backend.vulnintel.VulnIntelWorkerMode;

/**
 * 账号与口令由应用自己管（users 表 + JWT），不设 Spring Boot 的默认内存用户：
 * 它与业务账号体系无关，却会在每次启动时往日志里打一行自动生成的口令。
 */
@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
@EnableAsync
@EnableScheduling
public class CodeAuditBackendApplication {

	public static void main(String[] args) {
		if (VulnIntelWorkerMode.isWorkerLaunch(args)) {
			new SpringApplicationBuilder(CodeAuditBackendApplication.class)
					.profiles("vuln-intel-worker")
					.properties("spring.main.web-application-type=none")
					.run(args);
			return;
		}
		SpringApplication.run(CodeAuditBackendApplication.class, args);
	}

}
