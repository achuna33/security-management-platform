package com.codeaudit.code_audit_backend.license;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.license.core.LicensePayload;
import com.codeaudit.code_audit_backend.license.core.LicenseSignatureService;
import com.codeaudit.code_audit_backend.license.core.SignedLicenseEnvelope;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.core.io.ResourceLoader;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LicenseVerifierTest {

    private java.security.PrivateKey privateKey;
    private LicenseVerifier verifier;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair pair = gen.generateKeyPair();
        privateKey = pair.getPrivate();

        String pubPem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getEncoder().encodeToString(pair.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----";

        LicenseProperties props = new LicenseProperties();
        props.setPublicKeyPath("classpath:test-license-public.pem");

        ResourceLoader loader = new DefaultResourceLoader() {
            @Override
            public org.springframework.core.io.Resource getResource(String location) {
                return new org.springframework.core.io.ByteArrayResource(pubPem.getBytes()) {
                    @Override
                    public String getFilename() {
                        return "test-license-public.pem";
                    }
                };
            }
        };
        verifier = new LicenseVerifier(props, loader);
    }

    @Test
    void validLicensePasses() throws Exception {
        String raw = buildLicense(Instant.now().plus(30, ChronoUnit.DAYS));
        LicenseVerifyResult result = verifier.verifyRawContent(raw);
        assertTrue(result.isValid());
    }

    @Test
    void tamperedPayloadFails() throws Exception {
        String raw = buildLicense(Instant.now().plus(30, ChronoUnit.DAYS));
        SignedLicenseEnvelope env = JSON.parseObject(raw, SignedLicenseEnvelope.class);
        LicensePayload payload = LicenseSignatureService.parsePayloadFromBase64(env.getPayload());
        payload.setExpiresAt(Instant.now().plus(3650, ChronoUnit.DAYS).toString());
        env.setPayload(LicenseSignatureService.buildPayloadBase64(payload));
        LicenseVerifyResult result = verifier.verifyRawContent(JSON.toJSONString(env));
        assertFalse(result.isValid());
    }

    @Test
    void expiredLicenseFails() throws Exception {
        String raw = buildLicense(Instant.now().minus(1, ChronoUnit.DAYS));
        LicenseVerifyResult result = verifier.verifyRawContent(raw);
        assertFalse(result.isValid());
    }

    private String buildLicense(Instant expires) throws Exception {
        LicensePayload payload = new LicensePayload();
        payload.setLicenseId(UUID.randomUUID().toString());
        payload.setCustomer("Test Co");
        payload.setProduct(LicenseSignatureService.PRODUCT_CODE);
        payload.setIssuedAt(Instant.now().toString());
        payload.setExpiresAt(expires.toString());

        String payloadB64 = LicenseSignatureService.buildPayloadBase64(payload);
        String sig = LicenseSignatureService.signPayloadBase64(payloadB64, privateKey);

        SignedLicenseEnvelope envelope = new SignedLicenseEnvelope();
        envelope.setVersion(SignedLicenseEnvelope.VERSION);
        envelope.setPayload(payloadB64);
        envelope.setSignature(sig);
        return JSON.toJSONString(envelope);
    }
}
