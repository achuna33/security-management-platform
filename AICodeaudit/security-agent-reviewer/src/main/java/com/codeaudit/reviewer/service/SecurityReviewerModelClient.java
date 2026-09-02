package com.codeaudit.reviewer.service;

import com.codeaudit.reviewer.config.ReviewerRuntimeConfig;
import com.codeaudit.reviewer.model.ReviewRequest;
import com.codeaudit.reviewer.model.ReviewResponse;

public interface SecurityReviewerModelClient {
    ReviewResponse review(ReviewRequest request, ReviewerRuntimeConfig config);
}
