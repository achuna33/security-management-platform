package com.codeaudit.code_audit_backend.webhook;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertThrows;

public class WebhookUrlValidatorTest {

    @Test
    public void acceptsPublicHttpsUrl() {
        WebhookUrlValidator.validate("https://example.com/webhook");
    }

    @Test
    public void rejectsLocalhost() {
        assertThrows(IllegalArgumentException.class, () ->
                WebhookUrlValidator.validate("http://localhost/webhook"));
    }

    @Test
    public void rejectsPrivateIp() {
        assertThrows(IllegalArgumentException.class, () ->
                WebhookUrlValidator.validate("http://192.168.1.1/webhook"));
    }

    @Test
    public void rejectsInvalidScheme() {
        assertThrows(IllegalArgumentException.class, () ->
                WebhookUrlValidator.validate("ftp://example.com/webhook"));
    }
}
