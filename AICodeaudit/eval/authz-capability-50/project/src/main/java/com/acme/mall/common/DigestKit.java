package com.acme.mall.common;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * 常用摘要工具。
 */
public final class DigestKit {

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private DigestKit() {
    }

    public static String md5Hex(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("MD5");
            byte[] raw = digest.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(raw.length * 2);
            for (byte b : raw) {
                sb.append(HEX[(b >> 4) & 0x0F]);
                sb.append(HEX[b & 0x0F]);
            }
            return sb.toString();
        } catch (Exception ex) {
            throw new BizException(ErrorCode.SYSTEM_ERROR, "摘要计算失败");
        }
    }

    public static String sha256Hex(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] raw = digest.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(raw.length * 2);
            for (byte b : raw) {
                sb.append(HEX[(b >> 4) & 0x0F]);
                sb.append(HEX[b & 0x0F]);
            }
            return sb.toString();
        } catch (Exception ex) {
            throw new BizException(ErrorCode.SYSTEM_ERROR, "摘要计算失败");
        }
    }
}
