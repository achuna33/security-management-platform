package com.codeaudit.aiauditworker;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/** AI 审计 worker 薄壳（方案 S4-4a）：V1 职责 = 承载 AI_MEM CLI 执行 + playbook 挂载。 */
@SpringBootApplication
public class AiAuditWorkerApplication {

    public static void main(String[] args) {
        SpringApplication.run(AiAuditWorkerApplication.class, args);
    }
}
