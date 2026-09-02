package com.codeaudit.reviewer;

import com.codeaudit.reviewer.config.ReviewerProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties(ReviewerProperties.class)
public class SecurityAgentReviewerApplication {

    public static void main(String[] args) {
        SpringApplication.run(SecurityAgentReviewerApplication.class, args);
    }
}
