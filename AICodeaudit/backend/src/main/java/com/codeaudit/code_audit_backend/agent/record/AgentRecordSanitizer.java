package com.codeaudit.code_audit_backend.agent.record;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/** Bounds each field before serialization; JSON is never cut in the middle. */
@Component
@RequiredArgsConstructor
public class AgentRecordSanitizer {
    static final int MAX_TEXT = 64000;
    static final int MAX_JSON = 256000;
    private static final String REDACTED = "[REDACTED]";
    private static final Pattern BEARER = Pattern.compile("(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]+");
    private static final Pattern API_TOKEN = Pattern.compile("\\bsk-[A-Za-z0-9_-]{12,}\\b");
    private static final Pattern CREDENTIAL_HEADER = Pattern.compile(
            "(?im)(\\b(?:authorization|proxy-authorization|cookie|set-cookie)\\s*:\\s*)[^\\r\\n]+");
    private static final String SECRET_NAME = "(?:api[_-]?key|access[_-]?token|refresh[_-]?token|authorization|password|passwd|client[_-]?secret|secret|cookie)";
    private static final Pattern QUOTED_SECRET = Pattern.compile("(?i)(\\b" + SECRET_NAME + "[\\\"']?\\s*[:=]\\s*[\\\"'])([^\\\"'\\r\\n]*)([\\\"'])");
    private static final Pattern PLAIN_SECRET = Pattern.compile("(?i)(\\b" + SECRET_NAME + "\\s*[:=]\\s*)([^\\s,;\\\"'{}]+)");
    private static final Pattern QUERY_SECRET = Pattern.compile("(?i)([?&](?:key|token|" + SECRET_NAME + ")=)[^&#\\s]+");
    private static final Pattern USER_INFO = Pattern.compile("(?i)(https?://)[^/@\\s]+:[^/@\\s]+@");
    private final ObjectMapper mapper;

    public Sanitized sanitize(Object value) {
        State state = new State();
        JsonNode result = visit(mapper.valueToTree(value), state, 0);
        if (result.toString().length() > MAX_JSON) {
            ObjectNode bounded = mapper.createObjectNode();
            bounded.put("preview", clip(result.toString(), MAX_TEXT));
            bounded.put("truncated", true);
            result = bounded;
            state.truncated = true;
        }
        return new Sanitized(result, state.truncated);
    }

    public Sanitized parse(String json) {
        if (json == null || json.trim().isEmpty()) {
            return sanitize(null);
        }
        try {
            return sanitize(mapper.readTree(json));
        } catch (Exception ignored) {
            ObjectNode legacy = mapper.createObjectNode();
            legacy.put("text", text(json));
            legacy.put("invalidJson", true);
            return new Sanitized(legacy, true);
        }
    }

    public String text(String value) {
        if (value == null) {
            return null;
        }
        // Redact the complete value first: truncation can remove a closing quote
        // and leave an otherwise recognizable credential visible in the preview.
        String safe = value;
        safe = CREDENTIAL_HEADER.matcher(safe).replaceAll("$1" + REDACTED);
        safe = BEARER.matcher(safe).replaceAll("Bearer " + REDACTED);
        safe = API_TOKEN.matcher(safe).replaceAll(REDACTED);
        safe = QUOTED_SECRET.matcher(safe).replaceAll("$1" + REDACTED + "$3");
        safe = PLAIN_SECRET.matcher(safe).replaceAll("$1" + REDACTED);
        safe = QUERY_SECRET.matcher(safe).replaceAll("$1" + REDACTED);
        return clip(USER_INFO.matcher(safe).replaceAll("$1" + REDACTED + "@"), MAX_TEXT);
    }

    private JsonNode visit(JsonNode node, State state, int depth) {
        if (++state.nodes > 4096 || depth > 20) {
            state.truncated = true;
            return TextNode.valueOf("[TRUNCATED]");
        }
        if (node == null || node.isNull()) {
            return mapper.getNodeFactory().nullNode();
        }
        if (node.isTextual()) {
            state.truncated |= node.textValue().length() > MAX_TEXT;
            return TextNode.valueOf(text(node.textValue()));
        }
        if (node.isObject()) {
            ObjectNode result = mapper.createObjectNode();
            Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
            int count = 0;
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> field = fields.next();
                if (++count > 256 || state.nodes > 4096) {
                    state.truncated = true;
                    break;
                }
                String key = clip(field.getKey(), 256);
                if (secretField(key)) {
                    result.put(key, REDACTED);
                } else {
                    result.set(key, visit(field.getValue(), state, depth + 1));
                }
            }
            return result;
        }
        if (node.isArray()) {
            ArrayNode result = mapper.createArrayNode();
            int count = 0;
            for (JsonNode item : node) {
                if (++count > 256 || state.nodes > 4096) {
                    state.truncated = true;
                    break;
                }
                result.add(visit(item, state, depth + 1));
            }
            return result;
        }
        return node;
    }

    private boolean secretField(String key) {
        String name = key.replaceAll("[^A-Za-z0-9]", "").toLowerCase(Locale.ROOT);
        return name.equals("headers") || name.equals("requestheaders") || name.equals("responseheaders")
                || name.contains("apikey") || name.contains("password") || name.contains("passwd")
                || name.contains("secret") || name.equals("authorization") || name.equals("cookie")
                || name.equals("setcookie") || name.equals("token") || name.equals("accesstoken")
                || name.equals("refreshtoken");
    }

    static String clip(String value, int limit) {
        if (value == null || value.length() <= limit) {
            return value;
        }
        int end = Character.isHighSurrogate(value.charAt(limit - 1)) ? limit - 1 : limit;
        return value.substring(0, end);
    }

    private static class State {
        boolean truncated;
        int nodes;
    }

    public static final class Sanitized {
        public final JsonNode value;
        public final boolean truncated;
        Sanitized(JsonNode value, boolean truncated) {
            this.value = value;
            this.truncated = truncated;
        }
    }
}
