package com.codeaudit.code_audit_backend.license.core;

import com.alibaba.fastjson2.JSON;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * 签发与验签共用：签名输入为 payload 字段的 Base64 解码字节。
 */
public final class LicenseSignatureService {

    public static final String PRODUCT_CODE = "AICodeaudit";

    private LicenseSignatureService() {
    }

    public static String buildPayloadBase64(LicensePayload payload) {
        String json = JSON.toJSONString(payload);
        return Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    public static LicensePayload parsePayloadFromBase64(String payloadBase64) {
        byte[] decoded = Base64.getDecoder().decode(payloadBase64);
        return JSON.parseObject(new String(decoded, StandardCharsets.UTF_8), LicensePayload.class);
    }

    public static String signPayloadBase64(String payloadBase64, PrivateKey privateKey) throws Exception {
        byte[] payloadBytes = Base64.getDecoder().decode(payloadBase64);
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(privateKey);
        signature.update(payloadBytes);
        return Base64.getEncoder().encodeToString(signature.sign());
    }

    public static boolean verifyPayloadBase64(String payloadBase64, String signatureBase64, PublicKey publicKey) {
        try {
            byte[] payloadBytes = Base64.getDecoder().decode(payloadBase64);
            byte[] sigBytes = Base64.getDecoder().decode(signatureBase64);
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(publicKey);
            signature.update(payloadBytes);
            return signature.verify(sigBytes);
        } catch (Exception e) {
            return false;
        }
    }

    public static PublicKey loadPublicKeyFromPem(String pem) throws Exception {
        String normalized = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        byte[] keyBytes = Base64.getDecoder().decode(normalized);
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(keyBytes));
    }

    public static PrivateKey loadPrivateKeyFromPem(String pem) throws Exception {
        String normalized = pem
                .replace("-----BEGIN RSA PRIVATE KEY-----", "")
                .replace("-----END RSA PRIVATE KEY-----", "")
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");
        byte[] keyBytes = Base64.getDecoder().decode(normalized);
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(keyBytes));
    }

    public static String sha256Hex(String content) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(content.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
