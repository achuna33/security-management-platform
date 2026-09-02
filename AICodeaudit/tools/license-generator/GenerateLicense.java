import com.alibaba.fastjson2.JSON;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.PrivateKey;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.UUID;

/**
 * 离线签发 license。用法:
 * javac -cp "../../backend/target/classes:../../backend/..." 较麻烦，推荐用 generate.sh
 */
public class GenerateLicense {

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("Usage: GenerateLicense <private.pem> <customer> <expires-yyyy-MM-dd> [output.lic]");
            System.exit(1);
        }
        String privatePemPath = args[0];
        String customer = args[1];
        String expiresDate = args[2];
        String output = args.length > 3 ? args[3] : "license.lic";

        String pem = new String(Files.readAllBytes(Paths.get(privatePemPath)), StandardCharsets.UTF_8);
        PrivateKey privateKey = loadPrivateKey(pem);

        LocalDate exp = LocalDate.parse(expiresDate, DateTimeFormatter.ISO_LOCAL_DATE);
        Instant expires = exp.atTime(23, 59, 59).toInstant(ZoneOffset.UTC);

        LicensePayload payload = new LicensePayload();
        payload.licenseId = UUID.randomUUID().toString();
        payload.customer = customer;
        payload.product = "AICodeaudit";
        payload.issuedAt = Instant.now().toString();
        payload.expiresAt = expires.toString();

        String payloadB64 = buildPayloadBase64(payload);
        String signature = signPayloadBase64(payloadB64, privateKey);

        SignedLicenseEnvelope envelope = new SignedLicenseEnvelope();
        envelope.version = 1;
        envelope.payload = payloadB64;
        envelope.signature = signature;

        String json = JSON.toJSONString(envelope);
        Files.write(Paths.get(output), json.getBytes(StandardCharsets.UTF_8));
        System.out.println("Wrote license: " + output);
        System.out.println("  licenseId: " + payload.licenseId);
        System.out.println("  expiresAt: " + payload.expiresAt);
    }

    static String buildPayloadBase64(LicensePayload payload) {
        String json = JSON.toJSONString(payload);
        return java.util.Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    static String signPayloadBase64(String payloadBase64, PrivateKey privateKey) throws Exception {
        byte[] payloadBytes = java.util.Base64.getDecoder().decode(payloadBase64);
        java.security.Signature signature = java.security.Signature.getInstance("SHA256withRSA");
        signature.initSign(privateKey);
        signature.update(payloadBytes);
        return java.util.Base64.getEncoder().encodeToString(signature.sign());
    }

    static PrivateKey loadPrivateKey(String pem) throws Exception {
        String normalized = pem
                .replace("-----BEGIN RSA PRIVATE KEY-----", "")
                .replace("-----END RSA PRIVATE KEY-----", "")
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");
        byte[] keyBytes = java.util.Base64.getDecoder().decode(normalized);
        return java.security.KeyFactory.getInstance("RSA")
                .generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(keyBytes));
    }

    static class LicensePayload {
        public String licenseId;
        public String customer;
        public String product;
        public String issuedAt;
        public String expiresAt;
    }

    static class SignedLicenseEnvelope {
        public int version;
        public String payload;
        public String signature;
    }
}
