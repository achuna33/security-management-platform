package com.benchmark.dubboroleguard;

import org.springframework.stereotype.Component;
import java.security.MessageDigest;

@Component
public class CallerRoleVerifier {

    private static final String SECRET = "dubbo-internal-shared-key";

    public boolean verify(String callerToken, String role) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest((role + ":" + SECRET).getBytes("UTF-8"));
            // 正确的十六进制编码（不是 byte[].toString()）
            StringBuilder hex = new StringBuilder();
            for (byte b : digest) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString().equals(callerToken);
        } catch (Exception e) {
            return false;
        }
    }
}
