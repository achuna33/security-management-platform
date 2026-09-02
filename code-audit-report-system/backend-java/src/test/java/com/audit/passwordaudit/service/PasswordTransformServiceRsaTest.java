package com.audit.passwordaudit.service;

import com.audit.passwordaudit.crypto.RsaPasswordCipher;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;

class PasswordTransformServiceRsaTest {
    @Test
    void computesRsaCiphertextUsingTheSuppliedPublicKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        String publicPem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(pair.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----";
        String privatePem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(pair.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----";

        PasswordTransformService service = new PasswordTransformService();
        String encrypted = service.compute("rsa", "123456", "corp", "prepend", publicPem, null);
        assertEquals("123456", RsaPasswordCipher.decrypt(encrypted, privatePem));
    }
}
