package com.codeaudit.javaanalysisworker.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

@Configuration
public class AnalysisWorkerExecutorConfig {

    @Bean(name = "analysisWorkerExecutor")
    public ThreadPoolTaskExecutor analysisWorkerExecutor(
            @Value("${java-analysis-worker.max-concurrent-runs:2}") int maxConcurrentRuns,
            @Value("${java-analysis-worker.queue-capacity:64}") int queueCapacity) {
        int workers = Math.max(1, maxConcurrentRuns);
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(workers);
        executor.setMaxPoolSize(workers);
        executor.setQueueCapacity(Math.max(0, queueCapacity));
        executor.setThreadNamePrefix("java-deep-worker-");
        executor.setWaitForTasksToCompleteOnShutdown(false);
        executor.initialize();
        return executor;
    }
}
