package com.audit.passwordaudit.crypto;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * RSA 私钥弱口令检测器（纯 JDK 实现，无三方依赖）。
 *
 * 检测思路：对加密的 RSA 私钥逐一使用弱口令字典中的口令尝试解密，解密成功即说明
 * 私钥口令命中弱口令；私钥本身未加密（无口令保护）时同样判定为高风险。
 *
 * 支持格式：
 * <ul>
 *   <li>PKCS#8 加密私钥（-----BEGIN ENCRYPTED PRIVATE KEY-----）：
 *       PBES2（PBKDF2 + AES-CBC / DESede-CBC / DES-CBC / RC2-CBC）与常见 PBES1
 *       （PBEWithMD5AndDES / PBEWithSHA1AndDESede / PBEWithSHA1AndRC2_40 等）</li>
 *   <li>OpenSSL 传统 PEM 加密私钥（-----BEGIN RSA PRIVATE KEY----- + Proc-Type: 4,ENCRYPTED）：
 *       EVP_BytesToKey(MD5) + AES-128/192/256-CBC、DES-EDE3-CBC、DES-CBC</li>
 *   <li>未加密私钥（-----BEGIN RSA PRIVATE KEY----- / -----BEGIN PRIVATE KEY-----）</li>
 * </ul>
 *
 * 暂不支持 OpenSSH 格式（-----BEGIN OPENSSH PRIVATE KEY-----，基于 bcrypt 派生，
 * 且纯 JDK 无法计算），检测时返回 {@link KeyType#OPENSSH} 由调用方提示。
 */
public final class RsaPrivateKeyCracker {

    /** 私钥格式类型 */
    public enum KeyType {
        /** PKCS#8 加密私钥（BEGIN ENCRYPTED PRIVATE KEY） */
        PKCS8_ENCRYPTED,
        /** OpenSSL 传统 PEM 加密私钥（Proc-Type: 4,ENCRYPTED） */
        OPENSSL_LEGACY,
        /** 未加密私钥（无口令保护） */
        UNENCRYPTED,
        /** OpenSSH 格式（暂不支持） */
        OPENSSH,
        /** 无法识别 */
        UNKNOWN
    }

    private static final Pattern DEK_INFO = Pattern.compile(
            "DEK-Info:\\s*([A-Za-z0-9-]+)\\s*,\\s*([0-9a-fA-F]+)");

    private static final String OID_PBES2 = "1.2.840.113549.1.5.13";
    private static final String OID_PBKDF2 = "1.2.840.113549.1.5.12";
    private static final String OID_HMAC_SHA1 = "1.2.840.113549.2.7";
    private static final String OID_HMAC_SHA224 = "1.2.840.113549.2.8";
    private static final String OID_HMAC_SHA256 = "1.2.840.113549.2.9";
    private static final String OID_HMAC_SHA384 = "1.2.840.113549.2.10";
    private static final String OID_HMAC_SHA512 = "1.2.840.113549.2.11";
    private static final String OID_AES128_CBC = "2.16.840.1.101.3.4.1.2";
    private static final String OID_AES192_CBC = "2.16.840.1.101.3.4.1.22";
    private static final String OID_AES256_CBC = "2.16.840.1.101.3.4.1.42";
    private static final String OID_DES_EDE3_CBC = "1.2.840.113549.3.7";
    private static final String OID_DES_CBC = "1.3.14.3.2.7";
    private static final String OID_RC2_CBC = "1.2.840.113549.3.2";

    /** PBKDF2 迭代次数超过该阈值时限制字典尝试条数，避免单次检测耗时过长 */
    private static final int HIGH_ITERATION_THRESHOLD = 20000;
    /** 高迭代 PBES2 私钥的字典尝试上限 */
    private static final int HIGH_ITERATION_ATTEMPT_LIMIT = 5000;

    private RsaPrivateKeyCracker() {
    }

    // ==================== 对外接口 ====================

    /**
     * 识别 RSA 私钥 PEM 文本的格式类型。
     */
    public static KeyType detect(String pem) {
        String text = normalize(pem);
        if (text.isEmpty()) {
            return KeyType.UNKNOWN;
        }
        if (text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
            return KeyType.PKCS8_ENCRYPTED;
        }
        if (text.contains("-----BEGIN OPENSSH PRIVATE KEY-----")) {
            return KeyType.OPENSSH;
        }
        boolean rsaOrPkcs8 = text.contains("-----BEGIN RSA PRIVATE KEY-----")
                || text.contains("-----BEGIN PRIVATE KEY-----");
        if (!rsaOrPkcs8) {
            return KeyType.UNKNOWN;
        }
        if (text.contains("Proc-Type: 4,ENCRYPTED") || text.contains("DEK-Info:")) {
            return KeyType.OPENSSL_LEGACY;
        }
        return KeyType.UNENCRYPTED;
    }

    /**
     * 使用指定口令尝试解密 RSA 私钥，成功返回 true。口令错误或格式不支持时返回 false。
     */
    public static boolean decrypt(String pem, String password) {
        try {
            KeyType type = detect(pem);
            if (type == KeyType.PKCS8_ENCRYPTED) {
                return decryptPkcs8(pem, password);
            }
            if (type == KeyType.OPENSSL_LEGACY) {
                return decryptOpenSslLegacy(pem, password);
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 返回该私钥可安全尝试的字典条数上限。
     * PKCS#8 PBES2 且 PBKDF2 迭代次数过高时限制尝试数量，其余格式可全量尝试。
     */
    public static int maxSafeAttempts(String pem) {
        try {
            if (detect(pem) != KeyType.PKCS8_ENCRYPTED) {
                return Integer.MAX_VALUE;
            }
            int iterations = parsePbes2Iterations(pemBodyBytes(pem, "ENCRYPTED PRIVATE KEY"));
            return iterations > HIGH_ITERATION_THRESHOLD ? HIGH_ITERATION_ATTEMPT_LIMIT : Integer.MAX_VALUE;
        } catch (Exception e) {
            return Integer.MAX_VALUE;
        }
    }

    // ==================== PKCS#8 解密 ====================

    private static boolean decryptPkcs8(String pem, String password) throws Exception {
        byte[] der = pemBodyBytes(pem, "ENCRYPTED PRIVATE KEY");
        if (der.length == 0) {
            return false;
        }
        DerReader reader = new DerReader(der);
        byte[] infoSeq = reader.readSequence();
        DerReader r = new DerReader(infoSeq);
        byte[] algIdSeq = r.readSequence();
        DerReader ar = new DerReader(algIdSeq);
        String algOid = oidToString(ar.readOid());
        byte[] algParamsTlv = ar.hasMore() ? ar.readTlvBytes() : null;
        byte[] encryptedData = r.readOctetString();

        if (OID_PBES2.equals(algOid)) {
            return decryptPbes2(algParamsTlv, encryptedData, password);
        }
        String jceName = pbes1Name(algOid);
        if (jceName == null || algParamsTlv == null) {
            return false;
        }
        AlgorithmParameters params = AlgorithmParameters.getInstance(jceName);
        params.init(algParamsTlv);
        PBEParameterSpec pbeSpec = params.getParameterSpec(PBEParameterSpec.class);
        SecretKeyFactory factory = SecretKeyFactory.getInstance(jceName);
        SecretKey key = factory.generateSecret(new PBEKeySpec(toChars(password)));
        Cipher cipher = Cipher.getInstance(jceName);
        cipher.init(Cipher.DECRYPT_MODE, key, pbeSpec);
        return validAsn1(cipher.doFinal(encryptedData));
    }

    private static boolean decryptPbes2(byte[] pbes2ParamsTlv, byte[] encryptedData, String password) throws Exception {
        if (pbes2ParamsTlv == null || encryptedData == null) {
            return false;
        }
        DerReader outer = new DerReader(pbes2ParamsTlv);
        byte[] pbes2Seq = outer.readSequence();
        DerReader r = new DerReader(pbes2Seq);
        byte[] kdfAlgSeq = r.readSequence();
        DerReader kdf = new DerReader(kdfAlgSeq);
        String kdfOid = oidToString(kdf.readOid());
        byte[] kdfParams = kdf.hasMore() ? kdf.readTlvContent() : null;
        byte[] encAlgSeq = r.readSequence();
        DerReader enc = new DerReader(encAlgSeq);
        String encOid = oidToString(enc.readOid());
        byte[] iv = enc.hasMore() ? enc.readTlvContent() : null;

        if (!OID_PBKDF2.equals(kdfOid) || kdfParams == null || iv == null) {
            return false;
        }
        DerReader pr = new DerReader(kdfParams);
        byte[] salt = pr.readOctetString();
        int iterations = new BigInteger(pr.readInteger()).intValue();
        int explicitKeyLengthOctets = 0;
        String prfOid = OID_HMAC_SHA1;
        while (pr.hasMore()) {
            int tag = pr.peekTag();
            if (tag == 0x02) {
                explicitKeyLengthOctets = new BigInteger(pr.readInteger()).intValue();
            } else if (tag == 0x30) {
                byte[] prfSeq = pr.readSequence();
                DerReader fr = new DerReader(prfSeq);
                prfOid = oidToString(fr.readOid());
                break;
            } else {
                break;
            }
        }

        Scheme scheme = schemeByOid(encOid);
        if (scheme == null) {
            return false;
        }
        String kdfName = prfToKdfName(prfOid);
        if (kdfName == null) {
            return false;
        }
        int keyLengthBits = explicitKeyLengthOctets > 0 ? explicitKeyLengthOctets * 8 : scheme.keyLengthBits;
        SecretKeyFactory factory = SecretKeyFactory.getInstance(kdfName);
        PBEKeySpec keySpec = new PBEKeySpec(toChars(password), salt, iterations, keyLengthBits);
        SecretKey key = factory.generateSecret(keySpec);
        Cipher cipher = Cipher.getInstance(scheme.transform);
        cipher.init(Cipher.DECRYPT_MODE,
                new SecretKeySpec(key.getEncoded(), scheme.keyAlgorithm), new IvParameterSpec(iv));
        return validAsn1(cipher.doFinal(encryptedData));
    }

    // ==================== OpenSSL 传统 PEM 解密 ====================

    private static boolean decryptOpenSslLegacy(String pem, String password) throws Exception {
        String text = normalize(pem);
        Matcher matcher = DEK_INFO.matcher(text);
        if (!matcher.find()) {
            return false;
        }
        String cipherName = matcher.group(1).trim().toUpperCase(Locale.ROOT);
        byte[] dekBytes = fromHex(matcher.group(2));
        LegacySpec spec = legacySpec(cipherName);
        if (spec == null || dekBytes.length < spec.ivLen) {
            return false;
        }
        byte[] iv = Arrays.copyOfRange(dekBytes, 0, spec.ivLen);
        // 兼容两种 OpenSSL 传统格式：
        //  OpenSSL 1.x：DEK-Info = IV(ivLen) + salt(8)，salt 在 IV 之后；
        //  OpenSSL 3.x：DEK-Info = IV(ivLen)，EVP_BytesToKey 复用 IV 前 8 字节作为 salt。
        byte[] salt = dekBytes.length >= spec.ivLen + 8
                ? Arrays.copyOfRange(dekBytes, spec.ivLen, spec.ivLen + 8)
                : Arrays.copyOfRange(dekBytes, 0, Math.min(8, dekBytes.length));
        String beginLabel = text.contains("-----BEGIN RSA PRIVATE KEY-----")
                ? "RSA PRIVATE KEY" : "PRIVATE KEY";
        byte[] body = pemBodyBytes(pem, beginLabel);
        byte[] key = evpBytesToKey(password, salt, spec.keyLen);
        Cipher cipher = Cipher.getInstance(spec.transform);
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, spec.keyAlgorithm), new IvParameterSpec(iv));
        return validAsn1(cipher.doFinal(body));
    }

    /** OpenSSL EVP_BytesToKey（MD5 迭代派生），无 "Salted__" 前缀（PEM 私钥格式）。 */
    private static byte[] evpBytesToKey(String password, byte[] salt, int keyLen) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] passwordBytes = password == null ? new byte[0] : password.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] previous = new byte[0];
        while (out.size() < keyLen) {
            md5.reset();
            md5.update(previous);
            md5.update(passwordBytes);
            md5.update(salt);
            previous = md5.digest();
            out.write(previous);
        }
        return Arrays.copyOf(out.toByteArray(), keyLen);
    }

    // ==================== 算法映射 ====================

    private static String pbes1Name(String oid) {
        if ("1.2.840.113549.1.5.3".equals(oid)) {
            return "PBEWithMD5AndDES";
        }
        if ("1.2.840.113549.1.5.6".equals(oid)) {
            return "PBEWithMD5AndRC2_40";
        }
        if ("1.2.840.113549.1.5.10".equals(oid)) {
            return "PBEWithSHA1AndDESede";
        }
        if ("1.2.840.113549.1.5.11".equals(oid)) {
            return "PBEWithSHA1AndRC2_40";
        }
        if ("1.2.840.113549.1.12.1.1".equals(oid)) {
            return "PBEWithSHA1AndRC2_40";
        }
        if ("1.2.840.113549.1.12.1.2".equals(oid)) {
            return "PBEWithSHA1AndRC2_128";
        }
        if ("1.2.840.113549.1.12.1.3".equals(oid)) {
            return "PBEWithSHA1AndDESede";
        }
        if ("1.2.840.113549.1.12.1.6".equals(oid)) {
            return "PBEWithSHA1AndDESede";
        }
        return null;
    }

    private static Scheme schemeByOid(String oid) {
        if (OID_AES128_CBC.equals(oid)) {
            return new Scheme("AES", "AES/CBC/PKCS5Padding", 128);
        }
        if (OID_AES192_CBC.equals(oid)) {
            return new Scheme("AES", "AES/CBC/PKCS5Padding", 192);
        }
        if (OID_AES256_CBC.equals(oid)) {
            return new Scheme("AES", "AES/CBC/PKCS5Padding", 256);
        }
        if (OID_DES_EDE3_CBC.equals(oid)) {
            return new Scheme("DESede", "DESede/CBC/PKCS5Padding", 192);
        }
        if (OID_DES_CBC.equals(oid)) {
            return new Scheme("DES", "DES/CBC/PKCS5Padding", 64);
        }
        if (OID_RC2_CBC.equals(oid)) {
            return new Scheme("RC2", "RC2/CBC/PKCS5Padding", 128);
        }
        return null;
    }

    private static String prfToKdfName(String oid) {
        if (OID_HMAC_SHA1.equals(oid)) {
            return "PBKDF2WithHmacSHA1";
        }
        if (OID_HMAC_SHA224.equals(oid)) {
            return "PBKDF2WithHmacSHA224";
        }
        if (OID_HMAC_SHA256.equals(oid)) {
            return "PBKDF2WithHmacSHA256";
        }
        if (OID_HMAC_SHA384.equals(oid)) {
            return "PBKDF2WithHmacSHA384";
        }
        if (OID_HMAC_SHA512.equals(oid)) {
            return "PBKDF2WithHmacSHA512";
        }
        return null;
    }

    private static LegacySpec legacySpec(String cipherName) {
        if ("AES-128-CBC".equals(cipherName)) {
            return new LegacySpec(16, 16, "AES", "AES/CBC/PKCS5Padding");
        }
        if ("AES-192-CBC".equals(cipherName)) {
            return new LegacySpec(24, 16, "AES", "AES/CBC/PKCS5Padding");
        }
        if ("AES-256-CBC".equals(cipherName)) {
            return new LegacySpec(32, 16, "AES", "AES/CBC/PKCS5Padding");
        }
        if ("DES-EDE3-CBC".equals(cipherName)) {
            return new LegacySpec(24, 8, "DESede", "DESede/CBC/PKCS5Padding");
        }
        if ("DES-CBC".equals(cipherName)) {
            return new LegacySpec(8, 8, "DES", "DES/CBC/PKCS5Padding");
        }
        return null;
    }

    // ==================== PBKDF2 迭代次数提取 ====================

    private static int parsePbes2Iterations(byte[] der) throws Exception {
        if (der == null || der.length == 0) {
            return 0;
        }
        DerReader reader = new DerReader(der);
        byte[] infoSeq = reader.readSequence();
        DerReader r = new DerReader(infoSeq);
        byte[] algIdSeq = r.readSequence();
        DerReader ar = new DerReader(algIdSeq);
        String algOid = oidToString(ar.readOid());
        if (!OID_PBES2.equals(algOid)) {
            return 0;
        }
        byte[] algParamsTlv = ar.hasMore() ? ar.readTlvBytes() : null;
        if (algParamsTlv == null) {
            return 0;
        }
        DerReader outer = new DerReader(algParamsTlv);
        byte[] pbes2Seq = outer.readSequence();
        DerReader pr = new DerReader(pbes2Seq);
        byte[] kdfAlgSeq = pr.readSequence();
        DerReader kdf = new DerReader(kdfAlgSeq);
        String kdfOid = oidToString(kdf.readOid());
        if (!OID_PBKDF2.equals(kdfOid)) {
            return 0;
        }
        byte[] kdfParams = kdf.hasMore() ? kdf.readTlvContent() : null;
        if (kdfParams == null) {
            return 0;
        }
        DerReader pr2 = new DerReader(kdfParams);
        pr2.readOctetString();
        return new BigInteger(pr2.readInteger()).intValue();
    }

    // ==================== 工具方法 ====================

    private static String normalize(String pem) {
        return pem == null ? "" : pem.replace("\r\n", "\n").trim();
    }

    /** 提取 PEM BEGIN/END 之间的 base64 内容，跳过 Proc-Type / DEK-Info 头行。 */
    private static byte[] pemBodyBytes(String pem, String label) {
        String begin = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        int beginIndex = pem.indexOf(begin);
        if (beginIndex < 0) {
            return new byte[0];
        }
        int contentStart = beginIndex + begin.length();
        int endIndex = pem.indexOf(end, contentStart);
        if (endIndex < 0) {
            return new byte[0];
        }
        StringBuilder base64 = new StringBuilder();
        for (String line : pem.substring(contentStart, endIndex).split("\\r?\\n")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("Proc-Type:") || trimmed.startsWith("DEK-Info:")) {
                continue;
            }
            base64.append(trimmed);
        }
        if (base64.length() == 0) {
            return new byte[0];
        }
        try {
            return Base64.getDecoder().decode(base64.toString());
        } catch (IllegalArgumentException e) {
            return new byte[0];
        }
    }

    /** 解密成功即说明口令正确：PKCS#8 / PKCS#1 私钥均为 ASN.1 SEQUENCE 开头。 */
    private static boolean validAsn1(byte[] data) {
        return data != null && data.length >= 4 && (data[0] & 0xff) == 0x30;
    }

    private static char[] toChars(String password) {
        return password == null ? new char[0] : password.toCharArray();
    }

    private static byte[] fromHex(String hex) {
        int length = hex.length();
        byte[] out = new byte[length / 2];
        for (int i = 0; i < length; i += 2) {
            out[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                    | Character.digit(hex.charAt(i + 1), 16));
        }
        return out;
    }

    private static String oidToString(byte[] content) {
        if (content == null || content.length == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        int first = content[0] & 0xff;
        sb.append(first / 40).append('.').append(first % 40);
        long value = 0;
        for (int i = 1; i < content.length; i++) {
            value = (value << 7) | (content[i] & 0x7f);
            if ((content[i] & 0x80) == 0) {
                sb.append('.').append(value);
                value = 0;
            }
        }
        return sb.toString();
    }

    private static final class Scheme {
        private final String keyAlgorithm;
        private final String transform;
        private final int keyLengthBits;

        Scheme(String keyAlgorithm, String transform, int keyLengthBits) {
            this.keyAlgorithm = keyAlgorithm;
            this.transform = transform;
            this.keyLengthBits = keyLengthBits;
        }
    }

    private static final class LegacySpec {
        private final int keyLen;
        private final int ivLen;
        private final String keyAlgorithm;
        private final String transform;

        LegacySpec(int keyLen, int ivLen, String keyAlgorithm, String transform) {
            this.keyLen = keyLen;
            this.ivLen = ivLen;
            this.keyAlgorithm = keyAlgorithm;
            this.transform = transform;
        }
    }

    /** 轻量 DER (ASN.1 BER/DER) 读取器，仅支持本类所需的 TLV 结构。 */
    private static final class DerReader {
        private final byte[] data;
        private int pos;

        DerReader(byte[] data) {
            this.data = data;
            this.pos = 0;
        }

        boolean hasMore() {
            return pos < data.length;
        }

        int peekTag() {
            if (pos >= data.length) {
                throw new IllegalStateException("DER 数据不足");
            }
            return data[pos] & 0xff;
        }

        private int readLength() {
            if (pos >= data.length) {
                throw new IllegalStateException("DER 长度不足");
            }
            int first = data[pos++] & 0xff;
            if (first < 0x80) {
                return first;
            }
            int count = first & 0x7f;
            if (count == 0 || count > 4) {
                throw new IllegalStateException("非法 DER 长度");
            }
            int length = 0;
            for (int i = 0; i < count; i++) {
                if (pos >= data.length) {
                    throw new IllegalStateException("DER 长度越界");
                }
                length = (length << 8) | (data[pos++] & 0xff);
            }
            return length;
        }

        byte[] readContent() {
            int length = readLength();
            if (pos + length > data.length) {
                throw new IllegalStateException("DER 内容越界");
            }
            byte[] content = Arrays.copyOfRange(data, pos, pos + length);
            pos += length;
            return content;
        }

        byte[] readSequence() {
            int tag = readTag();
            if (tag != 0x30) {
                throw new IllegalStateException("期望 SEQUENCE，实际 tag=0x" + Integer.toHexString(tag));
            }
            return readContent();
        }

        byte[] readOctetString() {
            int tag = readTag();
            if (tag != 0x04) {
                throw new IllegalStateException("期望 OCTET STRING，实际 tag=0x" + Integer.toHexString(tag));
            }
            return readContent();
        }

        byte[] readInteger() {
            int tag = readTag();
            if (tag != 0x02) {
                throw new IllegalStateException("期望 INTEGER，实际 tag=0x" + Integer.toHexString(tag));
            }
            return readContent();
        }

        byte[] readOid() {
            int tag = readTag();
            if (tag != 0x06) {
                throw new IllegalStateException("期望 OBJECT IDENTIFIER，实际 tag=0x" + Integer.toHexString(tag));
            }
            return readContent();
        }

        /** 读取任意一个完整 TLV 并返回其内容字节（丢弃 tag 与长度头）。 */
        byte[] readTlvContent() {
            readTag();
            return readContent();
        }

        /** 读取任意一个完整 TLV 并返回完整编码（含 tag 与长度头）。 */
        byte[] readTlvBytes() {
            int start = pos;
            readTag();
            int lengthFieldStart = pos;
            int length = readLength();
            int lengthFieldSize = pos - lengthFieldStart;
            int total = 1 + lengthFieldSize + length;
            pos = start;
            byte[] out = Arrays.copyOfRange(data, start, start + total);
            pos = start + total;
            return out;
        }

        private int readTag() {
            if (pos >= data.length) {
                throw new IllegalStateException("DER 数据不足");
            }
            return data[pos++] & 0xff;
        }
    }
}
