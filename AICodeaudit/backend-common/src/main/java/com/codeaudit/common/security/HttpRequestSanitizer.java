package com.codeaudit.common.security;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Bounds and redacts model supplied HTTP request examples before they are
 * persisted or returned by an API.  Request examples are untrusted text: a
 * model can accidentally repeat a real Authorization header, cookie, query
 * token, or a secret embedded in a JSON body.
 *
 * <p>This class deliberately has no Spring/Jackson dependency so the same
 * policy can be used by the scan-orchestrator and the backend assembly module.
 */
public final class HttpRequestSanitizer {

    public static final int MAX_PACKETS = 16;
    public static final int MAX_FIELDS_PER_PACKET = 64;
    public static final int MAX_PACKET_CHARS = 32768;
    public static final int MAX_TOTAL_CHARS = 131072;
    public static final String REDACTED = "[REDACTED]";

    private static final Pattern BEARER = Pattern.compile(
            "(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]{4,}");
    private static final Pattern BASIC = Pattern.compile(
            "(?i)\\bBasic\\s+[A-Za-z0-9+/=]{4,}");
    private static final Pattern HEADER = Pattern.compile(
            "(?im)(^\\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token)\\s*:\\s*)[^\\r\\n]*");
    private static final Pattern QUERY_SECRET = Pattern.compile(
            "(?i)([?&](?:api[_-]?key|access[_-]?token|refresh[_-]?token|authorization|token|secret|password|passwd|key)=)[^&#\\s]+(?:#[^\\s]*)?");
    private static final Pattern USER_INFO = Pattern.compile(
            "(?i)(https?://)[^/@\\s]+:[^/@\\s]+@");
    private static final Pattern JSON_SECRET = Pattern.compile(
            "(?i)([\\\"']?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|authorization|password|passwd|client[_-]?secret|secret|cookie|token)[\\\"']?\\s*[:=]\\s*[\\\"']?)([^\\\"'\\s,};&]+)([\\\"']?)");

    private HttpRequestSanitizer() {
    }

    /** Result includes whether an input was dropped or bounded. */
    public static final class Result {
        private final List<Map<String, Object>> packets;
        private final boolean truncated;
        private final int rawCount;

        private Result(List<Map<String, Object>> packets, boolean truncated, int rawCount) {
            this.packets = packets;
            this.truncated = truncated;
            this.rawCount = rawCount;
        }

        public List<Map<String, Object>> getPackets() {
            return packets;
        }

        public boolean isTruncated() {
            return truncated;
        }

        public int getRawCount() {
            return rawCount;
        }
    }

    /** Sanitize a list/singleton of packet values. */
    public static Result sanitizePackets(Object value) {
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        boolean[] truncated = new boolean[]{false};
        int[] rawCount = new int[]{0};
        appendValues(result, value, truncated, rawCount);

        int total = 0;
        List<Map<String, Object>> bounded = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> packet : result) {
            if (bounded.size() >= MAX_PACKETS) {
                truncated[0] = true;
                break;
            }
            int chars = estimateChars(packet);
            if (total + chars > MAX_TOTAL_CHARS) {
                truncated[0] = true;
                break;
            }
            total += chars;
            bounded.add(packet);
        }
        return new Result(bounded, truncated[0], rawCount[0]);
    }

    /** Sanitize a single raw request while preserving its line-oriented shape. */
    public static String sanitizeRaw(String raw) {
        if (raw == null) {
            return null;
        }
        String value = clip(raw, MAX_PACKET_CHARS);
        value = repairDoubleEscaped(value);
        value = HEADER.matcher(value).replaceAll("$1" + REDACTED);
        value = BEARER.matcher(value).replaceAll("Bearer " + REDACTED);
        value = BASIC.matcher(value).replaceAll("Basic " + REDACTED);
        value = QUERY_SECRET.matcher(value).replaceAll("$1" + REDACTED);
        value = USER_INFO.matcher(value).replaceAll("$1" + REDACTED + "@");
        value = JSON_SECRET.matcher(value).replaceAll("$1" + REDACTED + "$3");
        return clip(value, MAX_PACKET_CHARS);
    }

    /**
     * Repair a model packet whose newlines were double-escaped (the whole raw
     * string arrived as literal {@code \n}/{@code \"} sequences with no real
     * line break). Applied only in that unambiguous shape: a packet that keeps
     * any real CR/LF can legitimately embed literal escapes inside a JSON body,
     * so it is left untouched. Repair runs before redaction so the line-anchored
     * header patterns see real lines instead of swallowing escaped boundaries.
     */
    static String repairDoubleEscaped(String value) {
        if (value == null) {
            return null;
        }
        if (value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0
                || !(value.contains("\\n") || value.contains("\\r"))) {
            return value;
        }
        return value
                .replace("\\r\\n", "\r\n")
                .replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\t", "\t")
                .replace("\\\"", "\"");
    }

    private static void appendValues(List<Map<String, Object>> result, Object value,
                                     boolean[] truncated, int[] rawCount) {
        if (value == null) {
            return;
        }
        if (value instanceof Collection) {
            for (Object item : (Collection<?>) value) {
                rawCount[0]++;
                appendPacket(result, item, truncated);
                if (rawCount[0] > MAX_PACKETS * 4) {
                    truncated[0] = true;
                    break;
                }
            }
            return;
        }
        rawCount[0]++;
        appendPacket(result, value, truncated);
    }

    private static void appendPacket(List<Map<String, Object>> result, Object value,
                                     boolean[] truncated) {
        if (value instanceof String) {
            if (((String) value).length() > MAX_PACKET_CHARS) {
                truncated[0] = true;
            }
            String raw = sanitizeRaw((String) value);
            if (raw != null && !raw.trim().isEmpty()) {
                Map<String, Object> packet = new LinkedHashMap<String, Object>();
                packet.put("raw", raw);
                result.add(packet);
            }
            return;
        }
        if (!(value instanceof Map)) {
            truncated[0] = true;
            return;
        }
        Map<?, ?> source = (Map<?, ?>) value;
        Map<String, Object> packet = new LinkedHashMap<String, Object>();
        int fields = 0;
        for (Map.Entry<?, ?> entry : source.entrySet()) {
            if (entry.getKey() == null) {
                continue;
            }
            if (++fields > MAX_FIELDS_PER_PACKET) {
                truncated[0] = true;
                break;
            }
            String key = clip(String.valueOf(entry.getKey()), 128);
            packet.put(key, sanitizeValue(key, entry.getValue(), 0, truncated));
        }
        if (!packet.isEmpty()) {
            result.add(packet);
        }
    }

    private static Object sanitizeValue(String key, Object value, int depth,
                                        boolean[] truncated) {
        if (isSecretKey(key)) {
            return REDACTED;
        }
        if (value == null || value instanceof Number || value instanceof Boolean) {
            return value;
        }
        if (value instanceof String) {
            if (((String) value).length() > MAX_PACKET_CHARS) {
                truncated[0] = true;
            }
            return sanitizeRaw((String) value);
        }
        if (depth >= 6) {
            truncated[0] = true;
            return "[TRUNCATED]";
        }
        if (value instanceof Map) {
            Map<String, Object> nested = new LinkedHashMap<String, Object>();
            int count = 0;
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                if (entry.getKey() == null) {
                    continue;
                }
                if (++count > MAX_FIELDS_PER_PACKET) {
                    truncated[0] = true;
                    break;
                }
                String nestedKey = clip(String.valueOf(entry.getKey()), 128);
                nested.put(nestedKey, sanitizeValue(nestedKey, entry.getValue(), depth + 1, truncated));
            }
            return nested;
        }
        if (value instanceof Collection) {
            List<Object> nested = new ArrayList<Object>();
            int count = 0;
            for (Object item : (Collection<?>) value) {
                if (++count > MAX_FIELDS_PER_PACKET) {
                    truncated[0] = true;
                    break;
                }
                nested.add(sanitizeValue(key, item, depth + 1, truncated));
            }
            return nested;
        }
        return sanitizeRaw(String.valueOf(value));
    }

    private static boolean isSecretKey(String key) {
        if (key == null) {
            return false;
        }
        String normalized = key.replaceAll("[^A-Za-z0-9]", "").toLowerCase(Locale.ROOT);
        return normalized.equals("authorization") || normalized.equals("proxyauthorization")
                || normalized.equals("cookie") || normalized.equals("setcookie")
                || normalized.equals("headers") || normalized.equals("requestheaders")
                || normalized.equals("responseheaders") || normalized.contains("apikey")
                || normalized.contains("accesstoken") || normalized.contains("refreshtoken")
                || normalized.contains("password") || normalized.contains("passwd")
                || normalized.contains("clientsecret") || normalized.contains("secret")
                || normalized.equals("token") || normalized.endsWith("token");
    }

    private static int estimateChars(Map<String, Object> packet) {
        int size = String.valueOf(packet).length();
        return Math.min(size, MAX_PACKET_CHARS);
    }

    private static String clip(String value, int limit) {
        if (value == null || value.length() <= limit) {
            return value;
        }
        String suffix = "\n/* truncated */";
        int prefixLimit = Math.max(0, limit - suffix.length());
        int end = Character.isHighSurrogate(value.charAt(Math.max(0, prefixLimit - 1)))
                ? Math.max(0, prefixLimit - 1) : prefixLimit;
        return value.substring(0, end) + suffix;
    }
}
