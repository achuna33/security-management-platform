package com.codeaudit.reviewer.config;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ResponseStatusException;

@Component
public class ReviewerTokenValidator {

    private final String expectedToken;

    public ReviewerTokenValidator(ReviewerProperties properties) {
        this.expectedToken = properties.getAdminToken() == null
                ? ""
                : properties.getAdminToken().trim();
    }

    public void requireAuthorized(String authorization) {
        if (!StringUtils.hasText(expectedToken)) {
            return;
        }
        String expected = "Bearer " + expectedToken;
        if (!expected.equals(authorization)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "invalid reviewer service token");
        }
    }
}
