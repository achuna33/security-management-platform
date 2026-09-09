package com.codeaudit.reviewer.api;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.reviewer.config.ReviewerRuntimeConfig;
import com.codeaudit.reviewer.config.ReviewerRuntimeConfigService;
import com.codeaudit.reviewer.config.ReviewerTokenValidator;
import com.codeaudit.reviewer.model.ReviewResponse;
import com.codeaudit.reviewer.model.ReviewerConfigRequest;
import com.codeaudit.reviewer.model.ReviewerConfigStatus;
import com.codeaudit.reviewer.service.SecurityReviewService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/security-agent/reviewer/config")
public class ReviewerConfigController {

    private final ReviewerRuntimeConfigService configService;
    private final SecurityReviewService reviewService;
    private final ReviewerTokenValidator tokenValidator;

    public ReviewerConfigController(ReviewerRuntimeConfigService configService,
                                    SecurityReviewService reviewService,
                                    ReviewerTokenValidator tokenValidator) {
        this.configService = configService;
        this.reviewService = reviewService;
        this.tokenValidator = tokenValidator;
    }

    @GetMapping("/status")
    public ResponseEntity<ReviewerConfigStatus> status(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization) {
        tokenValidator.requireAuthorized(authorization);
        return ResponseEntity.ok(configService.status());
    }

    @PutMapping
    public ResponseEntity<ReviewerConfigStatus> update(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestBody ReviewerConfigRequest request) {
        tokenValidator.requireAuthorized(authorization);
        return ResponseEntity.ok(configService.apply(request));
    }

    @PostMapping("/test")
    public ResponseEntity<Map<String, Object>> test(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestBody ReviewerConfigRequest request) {
        tokenValidator.requireAuthorized(authorization);
        ReviewerRuntimeConfig preview = configService.preview(request);
        configService.validate(preview);
        Map<String, Object> result = new LinkedHashMap<>();
        if (!preview.isModelEnabled()) {
            result.put("success", false);
            result.put("message", "模型复核未启用");
            return ResponseEntity.ok(result);
        }
        try {
            ReviewResponse response = reviewService.test(preview);
            result.put("success", true);
            result.put("message", "Spring AI Alibaba / DashScope 模型连接成功");
            result.put("summary", response.getSummary());
        } catch (RuntimeException error) {
            result.put("success", false);
            result.put("message", "模型连接失败: " + safeMessage(error));
        }
        return ResponseEntity.ok(result);
    }

    private String safeMessage(RuntimeException error) {
        String message = error.getMessage();
        if (message == null || message.trim().isEmpty()) {
            return error.getClass().getSimpleName();
        }
        return message.length() > 240 ? message.substring(0, 240) : message;
    }
}
