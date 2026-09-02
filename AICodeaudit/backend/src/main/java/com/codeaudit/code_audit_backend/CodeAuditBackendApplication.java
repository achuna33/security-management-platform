package com.codeaudit.code_audit_backend;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.annotation.EnableScheduling;

import com.codeaudit.code_audit_backend.vulnintel.VulnIntelWorkerMode;

@SpringBootApplication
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
