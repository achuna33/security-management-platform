package com.audit.passwordaudit.crypto;

import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RsaPrivateKeyCrackerTest {

    private static final String DIR = "password-audit/rsa/";

    @Test
    void detectPkcs8Encrypted() throws IOException {
        assertEquals(RsaPrivateKeyCracker.KeyType.PKCS8_ENCRYPTED,
                RsaPrivateKeyCracker.detect(pem("rsa_pkcs8_pbes2.pem")));
        assertEquals(RsaPrivateKeyCracker.KeyType.PKCS8_ENCRYPTED,
                RsaPrivateKeyCracker.detect(pem("rsa_aes128.pem")));
        assertEquals(RsaPrivateKeyCracker.KeyType.PKCS8_ENCRYPTED,
                RsaPrivateKeyCracker.detect(pem("rsa_pkcs8_v1.pem")));
    }

    @Test
    void detectOpenSslLegacy() throws IOException {
        assertEquals(RsaPrivateKeyCracker.KeyType.OPENSSL_LEGACY,
                RsaPrivateKeyCracker.detect(pem("rsa_trad_aes128.pem")));
        assertEquals(RsaPrivateKeyCracker.KeyType.OPENSSL_LEGACY,
                RsaPrivateKeyCracker.detect(pem("rsa_trad_des3.pem")));
    }

    @Test
    void detectUnencrypted() throws IOException {
        assertEquals(RsaPrivateKeyCracker.KeyType.UNENCRYPTED,
                RsaPrivateKeyCracker.detect(pem("rsa_pkcs8_nocrypt.pem")));
        assertEquals(RsaPrivateKeyCracker.KeyType.UNENCRYPTED,
                RsaPrivateKeyCracker.detect(pem("rsa_trad_plain.pem")));
        assertEquals(RsaPrivateKeyCracker.KeyType.UNENCRYPTED,
                RsaPrivateKeyCracker.detect(pem("rsa_plain_pkcs1.pem")));
    }

    @Test
    void detectUnknownAndOpenSsh() {
        assertEquals(RsaPrivateKeyCracker.KeyType.UNKNOWN, RsaPrivateKeyCracker.detect("hello"));
        assertEquals(RsaPrivateKeyCracker.KeyType.UNKNOWN, RsaPrivateKeyCracker.detect(""));
        assertEquals(RsaPrivateKeyCracker.KeyType.OPENSSH,
                RsaPrivateKeyCracker.detect("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"));
    }

    @Test
    void pkcs8Pbes2Aes128CbcDecryptsWithCorrectPassword() throws IOException {
        String pem = pem("rsa_aes128.pem");
        assertTrue(RsaPrivateKeyCracker.decrypt(pem, "123456"));
        assertFalse(RsaPrivateKeyCracker.decrypt(pem, "wrong-password"));
        assertFalse(RsaPrivateKeyCracker.decrypt(pem, ""));
    }

    @Test
    void pkcs8Pbes2Aes256CbcHighIterationDecrypts() throws IOException {
        String pem = pem("rsa_pkcs8_pbes2.pem");
        assertTrue(RsaPrivateKeyCracker.decrypt(pem, "123456"));
        assertFalse(RsaPrivateKeyCracker.decrypt(pem, "nope"));
    }

    @Test
    void pkcs8Pbes2DesEde3CbcDecrypts() throws IOException {
        String pem = pem("rsa_des3.pem");
        assertTrue(RsaPrivateKeyCracker.decrypt(pem, "qwerty"));
        assertFalse(RsaPrivateKeyCracker.decrypt(pem, "wrong"));
    }

    @Test
    void pkcs8Pbes1Sha1Des3Decrypts() throws IOException {
        String pem = pem("rsa_pkcs8_v1.pem");
        assertTrue(RsaPrivateKeyCracker.decrypt(pem, "abc123"));
        assertFalse(RsaPrivateKeyCracker.decrypt(pem, "wrong"));
    }

    @Test
    void opensslLegacyAes128CbcDecrypts() throws IOException {
        String pem = pem("rsa_trad_aes128.pem");
        assertTrue(RsaPrivateKeyCracker.decrypt(pem, "123456"));
        assertFalse(RsaPrivateKeyCracker.decrypt(pem, "wrong"));
    }

    @Test
    void opensslLegacyDesEde3CbcDecrypts() throws IOException {
        String pem = pem("rsa_trad_des3.pem");
        assertTrue(RsaPrivateKeyCracker.decrypt(pem, "qwerty"));
        assertFalse(RsaPrivateKeyCracker.decrypt(pem, "wrong"));
    }

    @Test
    void decryptUnencryptedReturnsFalse() throws IOException {
        String pem = pem("rsa_pkcs8_nocrypt.pem");
        assertFalse(RsaPrivateKeyCracker.decrypt(pem, "123456"));
        assertFalse(RsaPrivateKeyCracker.decrypt(pem, ""));
    }

    @Test
    void maxSafeAttemptsAllowsFullForLegacy() throws IOException {
        assertEquals(Integer.MAX_VALUE,
                RsaPrivateKeyCracker.maxSafeAttempts(pem("rsa_trad_aes128.pem")));
        assertEquals(Integer.MAX_VALUE,
                RsaPrivateKeyCracker.maxSafeAttempts(pem("rsa_pkcs8_v1.pem")));
        assertEquals(Integer.MAX_VALUE,
                RsaPrivateKeyCracker.maxSafeAttempts(pem("rsa_pkcs8_nocrypt.pem")));
    }

    @Test
    void maxSafeAttemptsAllowsFullForModeratePbes2() throws IOException {
        // 10000 迭代低于阈值，允许全量尝试
        assertEquals(Integer.MAX_VALUE,
                RsaPrivateKeyCracker.maxSafeAttempts(pem("rsa_pkcs8_pbes2.pem")));
    }

    @Test
    void maxSafeAttemptsLimitsHighIterationPbes2() throws IOException {
        // 30000 迭代高于阈值，限制尝试前 5000 条
        assertEquals(5000,
                RsaPrivateKeyCracker.maxSafeAttempts(pem("rsa_pkcs8_pbes2_hi.pem")));
    }

    @Test
    void handlesCrlfLineEndings() throws IOException {
        String pem = pem("rsa_trad_aes128.pem").replace("\n", "\r\n");
        assertEquals(RsaPrivateKeyCracker.KeyType.OPENSSL_LEGACY, RsaPrivateKeyCracker.detect(pem));
        assertTrue(RsaPrivateKeyCracker.decrypt(pem, "123456"));
    }

    private static String pem(String name) throws IOException {
        ClassPathResource resource = new ClassPathResource(DIR + name);
        return new String(Files.readAllBytes(resource.getFile().toPath()), StandardCharsets.UTF_8);
    }
}
