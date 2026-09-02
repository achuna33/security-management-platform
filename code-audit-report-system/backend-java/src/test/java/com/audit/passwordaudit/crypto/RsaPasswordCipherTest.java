package com.audit.passwordaudit.crypto;

import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RsaPasswordCipherTest {
    @Test
    void decryptsPkcs8PrivateKeyBase64AndHexCiphertext() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        String privatePem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(pair.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----";

        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, pair.getPublic());
        byte[] encrypted = cipher.doFinal("123456".getBytes(StandardCharsets.UTF_8));

        assertEquals("123456", RsaPasswordCipher.decrypt(Base64.getEncoder().encodeToString(encrypted), privatePem));
        assertEquals("123456", RsaPasswordCipher.decrypt(toHex(encrypted), privatePem));
    }

    @Test
    void encryptsWithPublicPemForDictionaryLoading() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        String privatePem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(pair.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----";
        String publicPem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(pair.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----";

        String ciphertext = RsaPasswordCipher.encrypt("qwerty", publicPem);
        assertEquals("qwerty", RsaPasswordCipher.decrypt(ciphertext, privatePem));
    }

    @Test
    void rejectsMissingOrInvalidPrivateKey() {
        assertThrows(IllegalArgumentException.class,
                () -> RsaPasswordCipher.validatePrivateKey("-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----"));
        assertThrows(IllegalArgumentException.class,
                () -> RsaPasswordCipher.decrypt("not-a-ciphertext", ""));
    }

    @Test
    void dictionaryEncryptionValidationRequiresPublicKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        String privatePem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(pair.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----";
        String publicPem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(pair.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----";

        RsaPasswordCipher.validateKey(publicPem);
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> RsaPasswordCipher.validateKey(privatePem));
        assertTrue(error.getMessage().contains("公钥 PEM"));
    }

    private static String toHex(byte[] bytes) {
        StringBuilder builder = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            builder.append(String.format(java.util.Locale.ROOT, "%02x", value & 0xff));
        }
        return builder.toString();
    }
}
