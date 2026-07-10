package com.codeaudit.code_audit_backend.license;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.license.core.LicensePayload;
import com.codeaudit.code_audit_backend.license.core.LicenseSignatureService;
import com.codeaudit.code_audit_backend.license.core.SignedLicenseEnvelope;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Scanner;

@Component
public class LicenseVerifier {

    private final PublicKey publicKey;

    public LicenseVerifier(LicenseProperties properties, ResourceLoader resourceLoader) throws Exception {
        this.publicKey = loadPublicKey(properties.getPublicKeyPath(), resourceLoader);
    }

    public LicenseVerifyResult verifyRawContent(String rawContent) {
        if (rawContent == null || rawContent.trim().isEmpty()) {
            return LicenseVerifyResult.fail(LicenseInvalidReason.NOT_INSTALLED, "No license content");
        }
        try {
            SignedLicenseEnvelope envelope = JSON.parseObject(rawContent.trim(), SignedLicenseEnvelope.class);
            if (envelope == null || envelope.getPayload() == null || envelope.getSignature() == null) {
                return LicenseVerifyResult.fail(LicenseInvalidReason.MALFORMED, "Invalid envelope");
            }
            if (envelope.getVersion() != SignedLicenseEnvelope.VERSION) {
                return LicenseVerifyResult.fail(LicenseInvalidReason.MALFORMED, "Unsupported version");
            }
            if (!LicenseSignatureService.verifyPayloadBase64(
                    envelope.getPayload(), envelope.getSignature(), publicKey)) {
                return LicenseVerifyResult.fail(LicenseInvalidReason.INVALID_SIGNATURE, "Signature mismatch");
            }
            LicensePayload payload = LicenseSignatureService.parsePayloadFromBase64(envelope.getPayload());
            if (payload == null || payload.getLicenseId() == null || payload.getExpiresAt() == null) {
                return LicenseVerifyResult.fail(LicenseInvalidReason.MALFORMED, "Missing payload fields");
            }
            if (!LicenseSignatureService.PRODUCT_CODE.equals(payload.getProduct())) {
                return LicenseVerifyResult.fail(LicenseInvalidReason.WRONG_PRODUCT, "Wrong product");
            }
            Instant now = Instant.now();
            Instant expires = parseInstant(payload.getExpiresAt());
            if (payload.getIssuedAt() != null && !payload.getIssuedAt().isEmpty()) {
                Instant issued = parseInstant(payload.getIssuedAt());
                if (now.isBefore(issued)) {
                    return LicenseVerifyResult.fail(LicenseInvalidReason.MALFORMED, "License not yet valid");
                }
            }
            if (now.isAfter(expires)) {
                return LicenseVerifyResult.fail(LicenseInvalidReason.EXPIRED, "License expired");
            }
            return LicenseVerifyResult.ok(payload);
        } catch (Exception e) {
            return LicenseVerifyResult.fail(LicenseInvalidReason.MALFORMED, e.getMessage());
        }
    }

    public String contentHash(String rawContent) {
        return LicenseSignatureService.sha256Hex(rawContent == null ? "" : rawContent.trim());
    }

    private static Instant parseInstant(String iso) {
        try {
            return Instant.parse(iso);
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("Invalid date: " + iso, e);
        }
    }

    private static PublicKey loadPublicKey(String path, ResourceLoader resourceLoader) throws Exception {
        Resource resource = resourceLoader.getResource(path);
        InputStream in = resource.getInputStream();
        Scanner scanner = new Scanner(in, StandardCharsets.UTF_8.name()).useDelimiter("\\A");
        String pem = scanner.hasNext() ? scanner.next() : "";
        scanner.close();
        in.close();
        return LicenseSignatureService.loadPublicKeyFromPem(pem);
    }
}
