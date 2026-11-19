package com.acme.mall.common;

/**
 * 展示层脱敏工具。
 */
public final class PrivacyMasker {

    private PrivacyMasker() {
    }

    /**
     * 手机号保留前三后四。
     */
    public static String maskPhone(String phone) {
        if (phone == null || phone.length() < 7) {
            return "****";
        }
        return phone.substring(0, 3) + "****" + phone.substring(phone.length() - 4);
    }

    /**
     * 证件号保留前四后三。
     */
    public static String maskIdCard(String idCard) {
        if (idCard == null || idCard.length() < 8) {
            return "****";
        }
        return idCard.substring(0, 4) + "***********" + idCard.substring(idCard.length() - 3);
    }

    /**
     * 邮箱保留首字符与域名。
     */
    public static String maskEmail(String email) {
        if (email == null || !email.contains("@")) {
            return "****";
        }
        int at = email.indexOf('@');
        return email.charAt(0) + "****" + email.substring(at);
    }
}
