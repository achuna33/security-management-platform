package com.audit.passwordaudit.crypto;

public final class Sm3Digest {
    private static final int[] IV = {
            0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
            0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
    };

    private Sm3Digest() {
    }

    public static byte[] digest(byte[] input) {
        byte[] padded = pad(input);
        int[] state = IV.clone();
        int[] block = new int[16];
        for (int offset = 0; offset < padded.length; offset += 64) {
            for (int i = 0; i < 16; i++) {
                int p = offset + i * 4;
                block[i] = ((padded[p] & 0xff) << 24)
                        | ((padded[p + 1] & 0xff) << 16)
                        | ((padded[p + 2] & 0xff) << 8)
                        | (padded[p + 3] & 0xff);
            }
            compress(state, block);
        }
        byte[] out = new byte[32];
        for (int i = 0; i < state.length; i++) {
            intToBytes(state[i], out, i * 4);
        }
        return out;
    }

    private static byte[] pad(byte[] input) {
        int len = input == null ? 0 : input.length;
        long bitLen = (long) len * 8L;
        int padding = 64 - ((len + 1 + 8) % 64);
        if (padding == 64) {
            padding = 0;
        }
        byte[] out = new byte[len + 1 + padding + 8];
        if (len > 0) {
            System.arraycopy(input, 0, out, 0, len);
        }
        out[len] = (byte) 0x80;
        for (int i = 0; i < 8; i++) {
            out[out.length - 1 - i] = (byte) (bitLen >>> (8 * i));
        }
        return out;
    }

    private static void compress(int[] state, int[] block) {
        int[] w = new int[68];
        int[] wp = new int[64];
        System.arraycopy(block, 0, w, 0, 16);
        for (int j = 16; j < 68; j++) {
            w[j] = p1(w[j - 16] ^ w[j - 9] ^ Integer.rotateLeft(w[j - 3], 15))
                    ^ Integer.rotateLeft(w[j - 13], 7)
                    ^ w[j - 6];
        }
        for (int j = 0; j < 64; j++) {
            wp[j] = w[j] ^ w[j + 4];
        }

        int a = state[0];
        int b = state[1];
        int c = state[2];
        int d = state[3];
        int e = state[4];
        int f = state[5];
        int g = state[6];
        int h = state[7];

        for (int j = 0; j < 64; j++) {
            int tj = j < 16 ? 0x79cc4519 : 0x7a879d8a;
            int ss1 = Integer.rotateLeft(Integer.rotateLeft(a, 12) + e + Integer.rotateLeft(tj, j), 7);
            int ss2 = ss1 ^ Integer.rotateLeft(a, 12);
            int tt1 = ff(a, b, c, j) + d + ss2 + wp[j];
            int tt2 = gg(e, f, g, j) + h + ss1 + w[j];
            d = c;
            c = Integer.rotateLeft(b, 9);
            b = a;
            a = tt1;
            h = g;
            g = Integer.rotateLeft(f, 19);
            f = e;
            e = p0(tt2);
        }

        state[0] ^= a;
        state[1] ^= b;
        state[2] ^= c;
        state[3] ^= d;
        state[4] ^= e;
        state[5] ^= f;
        state[6] ^= g;
        state[7] ^= h;
    }

    private static int ff(int x, int y, int z, int j) {
        return j < 16 ? x ^ y ^ z : (x & y) | (x & z) | (y & z);
    }

    private static int gg(int x, int y, int z, int j) {
        return j < 16 ? x ^ y ^ z : (x & y) | (~x & z);
    }

    private static int p0(int x) {
        return x ^ Integer.rotateLeft(x, 9) ^ Integer.rotateLeft(x, 17);
    }

    private static int p1(int x) {
        return x ^ Integer.rotateLeft(x, 15) ^ Integer.rotateLeft(x, 23);
    }

    private static void intToBytes(int value, byte[] out, int offset) {
        out[offset] = (byte) (value >>> 24);
        out[offset + 1] = (byte) (value >>> 16);
        out[offset + 2] = (byte) (value >>> 8);
        out[offset + 3] = (byte) value;
    }
}
