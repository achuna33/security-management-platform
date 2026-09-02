package com.codeaudit.reviewer.api;

import com.codeaudit.reviewer.config.ReviewerTokenValidator;
import com.codeaudit.reviewer.model.ReviewRequest;
import com.codeaudit.reviewer.model.ReviewResponse;
import com.codeaudit.reviewer.service.SecurityReviewService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/security-agent/reviewer")
public class ReviewController {

    private final SecurityReviewService securityReviewService;
    private final ReviewerTokenValidator tokenValidator;

    public ReviewController(SecurityReviewService securityReviewService,
                            ReviewerTokenValidator tokenValidator) {
        this.securityReviewService = securityReviewService;
        this.tokenValidator = tokenValidator;
    }

    @PostMapping("/review")
    public ResponseEntity<ReviewResponse> review(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @Valid @RequestBody ReviewRequest request) {
        tokenValidator.requireAuthorized(authorization);
        return ResponseEntity.ok(securityReviewService.review(request));
    }
}
