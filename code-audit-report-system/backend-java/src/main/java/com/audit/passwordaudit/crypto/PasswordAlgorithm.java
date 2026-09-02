package com.audit.passwordaudit.crypto;

import java.util.Arrays;
import java.util.List;

public enum PasswordAlgorithm {
    MD5("md5", true, false, false),
    SHA1("sha1", true, false, false),
    SHA256("sha256", true, false, false),
    SHA512("sha512", true, false, false),
    SM3("sm3", true, false, false),
    AES_ECB("aes-ecb", false, true, false),
    AES_CBC("aes-cbc", false, true, true),
    DES_ECB("des-ecb", false, true, false),
    DES_CBC("des-cbc", false, true, true),
    TRIPLE_DES_ECB("3des-ecb", false, true, false),
    TRIPLE_DES_CBC("3des-cbc", false, true, true),
    SM4_ECB("sm4-ecb", false, true, false),
    SM4_CBC("sm4-cbc", false, true, true),
    RSA("rsa", false, false, false);

    /** @deprecated RSA now means RSA encrypted-password detection, not private-key password cracking. */
    @Deprecated
    public static final PasswordAlgorithm RSA_PRIVATE_KEY = RSA;

    private final String code;
    private final boolean digest;
    private final boolean cipher;
    private final boolean ivRequired;

    PasswordAlgorithm(String code, boolean digest, boolean cipher, boolean ivRequired) {
        this.code = code;
        this.digest = digest;
        this.cipher = cipher;
        this.ivRequired = ivRequired;
    }

    public String getCode() {
        return code;
    }

    public boolean isDigest() {
        return digest;
    }

    public boolean isCipher() {
        return cipher;
    }

    public boolean isIvRequired() {
        return ivRequired;
    }

    public static PasswordAlgorithm parse(String value) {
        String normalized = value == null || value.trim().isEmpty() ? "md5" : value.trim().toLowerCase();
        for (PasswordAlgorithm algorithm : values()) {
            if (algorithm.code.equals(normalized)) {
                return algorithm;
            }
        }
        throw new IllegalArgumentException("不支持的算法: " + value);
    }

    public static List<String> codes() {
        return Arrays.asList(
                "md5", "sha1", "sha256", "sha512", "sm3",
                "aes-ecb", "aes-cbc", "des-ecb", "des-cbc",
                "3des-ecb", "3des-cbc", "sm4-ecb", "sm4-cbc",
                "rsa");
    }
}
