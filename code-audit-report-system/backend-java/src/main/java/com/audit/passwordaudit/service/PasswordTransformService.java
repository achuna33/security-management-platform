package com.audit.passwordaudit.service;

import com.audit.passwordaudit.crypto.PasswordAlgorithm;
import com.audit.passwordaudit.crypto.RsaPasswordCipher;
import com.audit.passwordaudit.crypto.SaltMode;
import com.audit.passwordaudit.crypto.Sm3Digest;
import com.audit.passwordaudit.crypto.Sm4Cipher;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Locale;

public class PasswordTransformService {
    public String compute(
            String algorithmCode,
            String password,
            String salt,
            String saltModeCode,
            String keyHex,
        String ivHex) {
        PasswordAlgorithm algorithm = PasswordAlgorithm.parse(algorithmCode);
        validate(algorithm, keyHex, ivHex);
        if (algorithm == PasswordAlgorithm.RSA) {
            // RSA ciphertext is decrypted during auditing; salt is not part of the RSA scheme.
            return RsaPasswordCipher.encrypt(password == null ? "" : password, keyHex);
        }
        SaltMode saltMode = SaltMode.parse(saltModeCode);
        byte[] prepared = saltMode.prepare(password, salt);
        try {
            if (algorithm.isDigest()) {
                return digest(algorithm, prepared);
            }
            return encrypt(algorithm, prepared, decodeHex(keyHex), ivHex == null || ivHex.trim().isEmpty() ? null : decodeHex(ivHex));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("算法计算失败: " + e.getMessage(), e);
        }
    }

    public void validate(PasswordAlgorithm algorithm, String keyHex, String ivHex) {
        if (algorithm == PasswordAlgorithm.RSA) {
            RsaPasswordCipher.validatePublicKey(keyHex);
            return;
        }
        if (algorithm.isCipher() && (keyHex == null || keyHex.trim().isEmpty())) {
            throw new IllegalArgumentException("对称加密算法需要填写 Key hex");
        }
        if (algorithm.isIvRequired() && (ivHex == null || ivHex.trim().isEmpty())) {
            throw new IllegalArgumentException("CBC 算法需要填写 IV hex");
        }
        if (algorithm.isCipher()) {
            decodeHex(keyHex);
        }
        if (algorithm.isIvRequired()) {
            decodeHex(ivHex);
        }
    }

    private String digest(PasswordAlgorithm algorithm, byte[] input) throws GeneralSecurityException {
        if (algorithm == PasswordAlgorithm.SM3) {
            return toHex(Sm3Digest.digest(input));
        }
        MessageDigest digest = MessageDigest.getInstance(messageDigestName(algorithm));
        return toHex(digest.digest(input));
    }

    private String encrypt(PasswordAlgorithm algorithm, byte[] plaintext, byte[] key, byte[] iv)
            throws GeneralSecurityException {
        if (algorithm == PasswordAlgorithm.SM4_ECB) {
            return toHex(Sm4Cipher.encryptEcb(plaintext, key));
        }
        if (algorithm == PasswordAlgorithm.SM4_CBC) {
            return toHex(Sm4Cipher.encryptCbc(plaintext, key, iv));
        }
        Cipher cipher = Cipher.getInstance(cipherTransformation(algorithm));
        SecretKeySpec keySpec = new SecretKeySpec(key, keyAlgorithmName(algorithm));
        if (algorithm.isIvRequired()) {
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new IvParameterSpec(iv));
        } else {
            cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        }
        return toHex(cipher.doFinal(plaintext));
    }

    private String messageDigestName(PasswordAlgorithm algorithm) {
        switch (algorithm) {
            case MD5:
                return "MD5";
            case SHA1:
                return "SHA-1";
            case SHA256:
                return "SHA-256";
            case SHA512:
                return "SHA-512";
            default:
                throw new IllegalArgumentException("不支持的摘要算法: " + algorithm.getCode());
        }
    }

    private String cipherTransformation(PasswordAlgorithm algorithm) {
        switch (algorithm) {
            case AES_ECB:
                return "AES/ECB/PKCS5Padding";
            case AES_CBC:
                return "AES/CBC/PKCS5Padding";
            case DES_ECB:
                return "DES/ECB/PKCS5Padding";
            case DES_CBC:
                return "DES/CBC/PKCS5Padding";
            case TRIPLE_DES_ECB:
                return "DESede/ECB/PKCS5Padding";
            case TRIPLE_DES_CBC:
                return "DESede/CBC/PKCS5Padding";
            default:
                throw new IllegalArgumentException("不支持的对称算法: " + algorithm.getCode());
        }
    }

    private String keyAlgorithmName(PasswordAlgorithm algorithm) {
        switch (algorithm) {
            case AES_ECB:
            case AES_CBC:
                return "AES";
            case DES_ECB:
            case DES_CBC:
                return "DES";
            case TRIPLE_DES_ECB:
            case TRIPLE_DES_CBC:
                return "DESede";
            default:
                throw new IllegalArgumentException("不支持的 Key 算法: " + algorithm.getCode());
        }
    }

    private byte[] decodeHex(String value) {
        String hex = value == null ? "" : value.trim();
        if (hex.length() == 0 || hex.length() % 2 != 0) {
            throw new IllegalArgumentException("hex 参数长度不正确");
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < hex.length(); i += 2) {
            int hi = Character.digit(hex.charAt(i), 16);
            int lo = Character.digit(hex.charAt(i + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("hex 参数包含非法字符");
            }
            out[i / 2] = (byte) ((hi << 4) + lo);
        }
        return out;
    }

    private String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
        }
        return sb.toString();
    }
}
