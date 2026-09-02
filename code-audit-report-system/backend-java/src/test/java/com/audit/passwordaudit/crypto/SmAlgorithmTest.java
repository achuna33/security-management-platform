package com.audit.passwordaudit.crypto;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class SmAlgorithmTest {
    @Test
    void sm3MatchesKnownVector() {
        byte[] digest = Sm3Digest.digest("abc".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertEquals(
                "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
                toHex(digest));
    }

    @Test
    void sm4EcbFirstBlockMatchesKnownVector() {
        byte[] key = fromHex("0123456789abcdeffedcba9876543210");
        byte[] plaintext = fromHex("0123456789abcdeffedcba9876543210");
        byte[] ciphertext = Sm4Cipher.encryptEcb(plaintext, key);
        assertEquals(
                "681edf34d206965e86b3e94f536e4246",
                toHex(java.util.Arrays.copyOf(ciphertext, 16)));
    }

    private static byte[] fromHex(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < hex.length(); i += 2) {
            out[i / 2] = (byte) Integer.parseInt(hex.substring(i, i + 2), 16);
        }
        return out;
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xff));
        }
        return sb.toString();
    }
}
