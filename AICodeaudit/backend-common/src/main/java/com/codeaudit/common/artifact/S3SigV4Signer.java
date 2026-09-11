package com.codeaudit.common.artifact;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.TreeMap;

/**
 * AWS Signature Version 4 最小实现（S3 / MinIO 兼容，零 SDK 依赖）。
 *
 * <p>由 codestore 包同名 package-private 签名器收敛而来（M1 制品存储切换需要跨模块
 * 复用；codestore 的 {@code HttpObjectBlobStore} 已改为引用本类）。仅覆盖单对象
 * PUT/GET/HEAD/DELETE + GET 桶 ListObjectsV2 所需签名。
 *
 * <p>region 固定 us-east-1（MinIO 接受任意 region）；GET/HEAD/DELETE 的
 * payload 哈希沿用既有约定签 {@code EMPTY_SHA256}（MinIO 按请求头值参与验签，
 * 不校验下行载荷哈希），PUT 一律签实际 SHA-256。
 */
public final class S3SigV4Signer {

    /** 空载荷 SHA-256（GET/HEAD/DELETE 与空 PUT 的规范哈希值）。 */
    public static final String EMPTY_SHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private static final String ALGORITHM = "AWS4-HMAC-SHA256";
    private static final String REGION = "us-east-1";
    private static final String SERVICE = "s3";

    private S3SigV4Signer() {
    }

    /** 为一次请求计算 Authorization 头。host 形如 localhost:9000；path 为已编码对象路径。 */
    public static String authorization(String method, String hostWithPort, String encodedPath,
            String canonicalQuery, String payloadSha256Hex,
            String amzDate, String accessKey, String secretKey) {
        Map<String, String> headers = new TreeMap<String, String>();
        headers.put("host", hostWithPort);
        headers.put("x-amz-content-sha256", payloadSha256Hex);
        headers.put("x-amz-date", amzDate);

        StringBuilder canonicalHeaders = new StringBuilder();
        StringBuilder signedHeaders = new StringBuilder();
        for (Map.Entry<String, String> e : headers.entrySet()) {
            canonicalHeaders.append(e.getKey()).append(':').append(e.getValue().trim()).append('\n');
            if (signedHeaders.length() > 0) {
                signedHeaders.append(';');
            }
            signedHeaders.append(e.getKey());
        }

        String canonicalRequest = method + "\n"
                + (encodedPath == null || encodedPath.isEmpty() ? "/" : encodedPath) + "\n"
                + (canonicalQuery == null ? "" : canonicalQuery) + "\n"
                + canonicalHeaders + "\n"
                + signedHeaders + "\n"
                + payloadSha256Hex;

        String dateStamp = amzDate.substring(0, 8);
        String scope = dateStamp + "/" + REGION + "/" + SERVICE + "/aws4_request";
        String stringToSign = ALGORITHM + "\n"
                + amzDate + "\n"
                + scope + "\n"
                + sha256Hex(canonicalRequest);

        byte[] signingKey = hmacSha256(
                hmacSha256(
                        hmacSha256(
                                hmacSha256(("AWS4" + secretKey).getBytes(StandardCharsets.UTF_8), dateStamp),
                                REGION),
                        SERVICE),
                "aws4_request");

        String signature = hex(hmacSha256(signingKey, stringToSign));
        return ALGORITHM + " Credential=" + accessKey + "/" + scope
                + ", SignedHeaders=" + signedHeaders + ", Signature=" + signature;
    }

    public static String sha256Hex(String data) {
        return hex(sha256(data.getBytes(StandardCharsets.UTF_8)));
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static byte[] hmacSha256(byte[] key, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 failed", e);
        }
    }

    public static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    /** 对查询参数做 canonical 化：按 key 排序，key/value 均 URI 编码（编码保留 = 与 &amp;）。 */
    public static String canonicalQuery(Map<String, String> params) {
        if (params == null || params.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : new TreeMap<String, String>(params).entrySet()) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(urlEncode(e.getKey())).append('=')
                    .append(urlEncode(e.getValue() == null ? "" : e.getValue()));
        }
        return sb.toString();
    }

    public static String urlEncode(String value) {
        try {
            return URLEncoder.encode(value, "UTF-8")
                    .replace("+", "%20")
                    .replace("*", "%2A")
                    .replace("%7E", "~");
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }
}
