package com.audit.passwordaudit.crypto;

import javax.crypto.Cipher;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * RSA password-cipher support for offline weak-password auditing.
 *
 * <p>RSA encryption with standard padding is randomized, so the auditing flow
 * decrypts the supplied ciphertext with the authorized private key and then
 * compares the recovered plaintext with the password dictionary. Re-encrypting
 * every dictionary entry with a public key cannot produce comparable values.</p>
 */
public final class RsaPasswordCipher {
    private static final String PKCS1_HEADER = "-----BEGIN RSA PRIVATE KEY-----";
    private static final String PKCS1_FOOTER = "-----END RSA PRIVATE KEY-----";
    private static final String PKCS8_HEADER = "-----BEGIN PRIVATE KEY-----";
    private static final String PKCS8_FOOTER = "-----END PRIVATE KEY-----";
    private static final String PUBLIC_HEADER = "-----BEGIN PUBLIC KEY-----";
    private static final String PUBLIC_FOOTER = "-----END PUBLIC KEY-----";
    private static final String RSA_PUBLIC_HEADER = "-----BEGIN RSA PUBLIC KEY-----";
    private static final String RSA_PUBLIC_FOOTER = "-----END RSA PUBLIC KEY-----";
    private static final String PRIVATE_KEY_FORMAT_HINT =
            "请填写完整的未加密 RSA 私钥 PEM：-----BEGIN PRIVATE KEY----- ... -----END PRIVATE KEY-----（PKCS#8）"
                    + " 或 -----BEGIN RSA PRIVATE KEY----- ... -----END RSA PRIVATE KEY-----（PKCS#1）";
    private static final String PUBLIC_KEY_FORMAT_HINT =
            "请填写完整的 RSA 公钥 PEM：-----BEGIN PUBLIC KEY----- ... -----END PUBLIC KEY-----（X.509）"
                    + " 或 -----BEGIN RSA PUBLIC KEY----- ... -----END RSA PUBLIC KEY-----（PKCS#1）";
    private static final String CIPHERTEXT_FORMAT_HINT =
            "请填写不带 PEM 头尾的 Base64 或偶数位 hex RSA 密文";

    private RsaPasswordCipher() {
    }

    public static String decrypt(String ciphertext, String privateKeyPem) {
        try {
            PrivateKey privateKey = parsePrivateKey(privateKeyPem);
            byte[] encrypted = decodeCiphertext(ciphertext);
            Exception first = null;
            for (String transformation : new String[] {
                    "RSA/ECB/PKCS1Padding",
                    "RSA/ECB/OAEPWithSHA-1AndMGF1Padding",
                    "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"}) {
                try {
                    Cipher cipher = Cipher.getInstance(transformation);
                    cipher.init(Cipher.DECRYPT_MODE, privateKey);
                    return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
                } catch (Exception e) {
                    first = e;
                }
            }
            throw first == null ? new IllegalArgumentException("RSA 密文解密失败") : first;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("RSA 密文无法使用所提供的私钥解密：请确认密文为 Base64/hex，"
                    + "私钥与加密时的公钥匹配，且私钥为未加密 PKCS#8 或 PKCS#1 PEM。" + PRIVATE_KEY_FORMAT_HINT, e);
        }
    }

    /** Encrypt a password for password-library loading with an RSA public key. */
    public static String encrypt(String plaintext, String publicKeyPem) {
        try {
            PublicKey publicKey = parsePublicKey(publicKeyPem);
            Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            cipher.init(Cipher.ENCRYPT_MODE, publicKey);
            return Base64.getEncoder().encodeToString(cipher.doFinal(
                    (plaintext == null ? "" : plaintext).getBytes(StandardCharsets.UTF_8)));
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("RSA 密码加密失败", e);
        }
    }

    public static void validatePrivateKey(String privateKeyPem) {
        parsePrivateKey(privateKeyPem);
    }

    public static void validatePublicKey(String publicKeyPem) {
        parsePublicKey(publicKeyPem);
    }

    /** Validate the key used to generate encrypted password-library entries. */
    public static void validateKey(String pem) {
        validatePublicKey(pem);
    }

    private static PrivateKey parsePrivateKey(String pem) {
        if (pem == null || pem.trim().isEmpty()) {
            throw new IllegalArgumentException("RSA 密文检测需要填写 RSA 私钥 PEM。" + PRIVATE_KEY_FORMAT_HINT);
        }
        String normalized = pem.trim().replace("\r", "");
        if (normalized.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
                || normalized.contains("-----BEGIN OPENSSH PRIVATE KEY-----")) {
            throw new IllegalArgumentException("RSA 私钥格式不受支持：不支持带密码的加密私钥或 OPENSSH 私钥。"
                    + PRIVATE_KEY_FORMAT_HINT);
        }
        try {
            byte[] encoded;
            if (normalized.contains(PKCS8_HEADER)) {
                encoded = decodePem(normalized, PKCS8_HEADER, PKCS8_FOOTER, "RSA 私钥");
            } else if (normalized.contains(PKCS1_HEADER)) {
                encoded = wrapPkcs1PrivateKey(decodePem(normalized, PKCS1_HEADER, PKCS1_FOOTER, "RSA 私钥"));
            } else {
                throw new IllegalArgumentException("RSA 私钥 PEM 格式无效：" + PRIVATE_KEY_FORMAT_HINT);
            }
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(encoded));
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("RSA 私钥 PEM 内容无效：" + PRIVATE_KEY_FORMAT_HINT, e);
        }
    }

    private static PublicKey parsePublicKey(String pem) {
        if (pem == null || pem.trim().isEmpty()) {
            throw new IllegalArgumentException("RSA 加密需要填写 RSA 公钥 PEM。" + PUBLIC_KEY_FORMAT_HINT);
        }
        String normalized = pem.trim().replace("\r", "");
        try {
            byte[] encoded;
            if (normalized.contains(PUBLIC_HEADER)) {
                encoded = decodePem(normalized, PUBLIC_HEADER, PUBLIC_FOOTER, "RSA 公钥");
            } else if (normalized.contains(RSA_PUBLIC_HEADER)) {
                encoded = wrapPkcs1PublicKey(decodePem(normalized, RSA_PUBLIC_HEADER, RSA_PUBLIC_FOOTER, "RSA 公钥"));
            } else {
                throw new IllegalArgumentException("RSA 公钥 PEM 格式无效：" + PUBLIC_KEY_FORMAT_HINT);
            }
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(encoded));
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("RSA 公钥 PEM 内容无效：" + PUBLIC_KEY_FORMAT_HINT, e);
        }
    }

    private static byte[] decodeCiphertext(String value) {
        String normalized = value == null ? "" : value.trim().replaceAll("\\s+", "");
        if (normalized.isEmpty()) {
            throw new IllegalArgumentException("请输入 RSA 加密密码。" + CIPHERTEXT_FORMAT_HINT);
        }
        if (normalized.matches("(?i)[0-9a-f]+") && normalized.length() % 2 == 0) {
            byte[] bytes = new byte[normalized.length() / 2];
            for (int i = 0; i < normalized.length(); i += 2) {
                bytes[i / 2] = (byte) Integer.parseInt(normalized.substring(i, i + 2), 16);
            }
            return bytes;
        }
        try {
            return Base64.getDecoder().decode(normalized);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("RSA 加密密码格式无效：" + CIPHERTEXT_FORMAT_HINT, e);
        }
    }

    private static byte[] decodePem(String value, String header, String footer, String keyType) {
        String body = value.replace(header, "").replace(footer, "").replaceAll("\\s+", "");
        try {
            return Base64.getDecoder().decode(body);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(keyType + " PEM Base64 内容无效：请保留完整 PEM 头尾和中间的 Base64 内容", e);
        }
    }

    /** Wrap a PKCS#1 RSAPrivateKey DER sequence in the PKCS#8 PrivateKeyInfo envelope. */
    private static byte[] wrapPkcs1PrivateKey(byte[] pkcs1) {
        byte[] algorithmIdentifier = derSequence(
                derOid(new byte[] { 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01 }),
                new byte[] { 0x05, 0x00 });
        return derSequence(new byte[] { 0x02, 0x01, 0x00 }, algorithmIdentifier, der(0x04, pkcs1));
    }

    /** Wrap a PKCS#1 RSAPublicKey DER sequence in SubjectPublicKeyInfo. */
    private static byte[] wrapPkcs1PublicKey(byte[] pkcs1) {
        byte[] algorithmIdentifier = derSequence(
                derOid(new byte[] { 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01 }),
                new byte[] { 0x05, 0x00 });
        byte[] bitString = new byte[pkcs1.length + 1];
        System.arraycopy(pkcs1, 0, bitString, 1, pkcs1.length);
        return derSequence(algorithmIdentifier, der(0x03, bitString));
    }

    private static byte[] derOid(byte[] value) {
        return der(0x06, value);
    }

    private static byte[] derSequence(byte[]... values) {
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        for (byte[] value : values) {
            content.write(value, 0, value.length);
        }
        return der(0x30, content.toByteArray());
    }

    private static byte[] der(int tag, byte[] value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        writeDerLength(out, value.length);
        out.write(value, 0, value.length);
        return out.toByteArray();
    }

    private static void writeDerLength(ByteArrayOutputStream out, int length) {
        if (length < 128) {
            out.write(length);
            return;
        }
        int size = 0;
        for (int remaining = length; remaining > 0; remaining >>>= 8) {
            size++;
        }
        out.write(0x80 | size);
        for (int shift = (size - 1) * 8; shift >= 0; shift -= 8) {
            out.write((length >>> shift) & 0xff);
        }
    }
}
