package com.codeaudit.javaanalysisworker;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class JavaAnalysisWorkerApplication {

    public static void main(String[] args) {
        SpringApplication.run(JavaAnalysisWorkerApplication.class, args);
    }
}
