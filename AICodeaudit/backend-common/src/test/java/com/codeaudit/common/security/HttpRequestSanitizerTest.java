package com.codeaudit.common.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class HttpRequestSanitizerTest {

    @Test
    void redactsHeadersQueryUserInfoAndJsonSecrets() {
        String raw = "GET https://alice:password@api.example.test/v1?token=url-secret&x=1 HTTP/1.1\n"
                + "Authorization: Bearer header-secret\n"
                + "Cookie: sid=cookie-secret\n"
                + "Set-Cookie: refresh=refresh-secret\n"
                + "\n{\"password\":\"body-secret\",\"name\":\"ok\"}";

        String sanitized = HttpRequestSanitizer.sanitizeRaw(raw);

        assertTrue(sanitized.contains(HttpRequestSanitizer.REDACTED));
        assertFalse(sanitized.contains("header-secret"));
        assertFalse(sanitized.contains("cookie-secret"));
        assertFalse(sanitized.contains("refresh-secret"));
        assertFalse(sanitized.contains("url-secret"));
        assertFalse(sanitized.contains("body-secret"));
        assertFalse(sanitized.contains("password@"));
    }

    @Test
    void sanitizesMapStringAndCollectionInputs() {
        Map<String, Object> packet = new LinkedHashMap<String, Object>();
        packet.put("method", "POST");
        packet.put("headers", new LinkedHashMap<String, Object>(
                java.util.Collections.<String, Object>singletonMap("Authorization", "Bearer nested-secret")));
        packet.put("body", "{\"apiKey\":\"json-secret\"}");

        HttpRequestSanitizer.Result result = HttpRequestSanitizer.sanitizePackets(Arrays.asList(
                packet, "Authorization: Basic dXNlcjpwYXNz\n\nhello"));

        assertEquals(2, result.getPackets().size());
        assertEquals(2, result.getRawCount());
        String rendered = String.valueOf(result.getPackets());
        assertFalse(rendered.contains("nested-secret"));
        assertFalse(rendered.contains("json-secret"));
        assertFalse(rendered.contains("dXNlcjpwYXNz"));
        assertTrue(rendered.contains(HttpRequestSanitizer.REDACTED));
    }

    @Test
    void appliesPacketFieldAndTotalLimitsAndReportsTruncation() {
        List<Map<String, Object>> packets = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < HttpRequestSanitizer.MAX_PACKETS + 5; i++) {
            Map<String, Object> packet = new LinkedHashMap<String, Object>();
            packet.put("body", "small-" + i);
            packets.add(packet);
        }

        HttpRequestSanitizer.Result result = HttpRequestSanitizer.sanitizePackets(packets);

        assertEquals(HttpRequestSanitizer.MAX_PACKETS, result.getPackets().size());
        assertTrue(result.isTruncated());
        assertEquals(HttpRequestSanitizer.MAX_PACKETS + 5, result.getRawCount());

        List<String> largePackets = new ArrayList<String>();
        for (int i = 0; i < 6; i++) {
            largePackets.add(repeat('a', 30000));
        }
        HttpRequestSanitizer.Result total = HttpRequestSanitizer.sanitizePackets(largePackets);
        assertTrue(total.isTruncated());
        assertTrue(total.getPackets().size() < largePackets.size());

        Map<String, Object> manyFields = new LinkedHashMap<String, Object>();
        for (int i = 0; i < HttpRequestSanitizer.MAX_FIELDS_PER_PACKET + 4; i++) {
            manyFields.put("field" + i, i);
        }
        HttpRequestSanitizer.Result fields = HttpRequestSanitizer.sanitizePackets(manyFields);
        assertTrue(fields.isTruncated());
        assertTrue(fields.getPackets().get(0).size() <= HttpRequestSanitizer.MAX_FIELDS_PER_PACKET);
    }

    @Test
    void clipsSingleOversizedRawPacket() {
        String raw = repeat('x', HttpRequestSanitizer.MAX_PACKET_CHARS + 1000);
        HttpRequestSanitizer.Result result = HttpRequestSanitizer.sanitizePackets(raw);

        assertTrue(result.isTruncated());
        assertEquals(1, result.getPackets().size());
        String clipped = String.valueOf(result.getPackets().get(0).get("raw"));
        assertTrue(clipped.length() <= HttpRequestSanitizer.MAX_PACKET_CHARS);
        assertNotEquals(raw.length(), clipped.length());
    }

    @Test
    void repairsDoubleEscapedNewlinesBeforeRedaction() {
        // Model packet whose newlines/quotes were double-escaped: no real CR/LF,
        // literal \n and \" sequences throughout (P0 显示异常整改的原始形态).
        String escaped = "POST /api/resource/file/avatar HTTP/1.1\\n"
                + "Host: {{host}}\\n"
                + "Content-Type: multipart/form-data; boundary=----acmeboundary\\n"
                + "Cookie: sid=cookie-secret\\n"
                + "------acmeboundary\\n"
                + "Content-Disposition: form-data; name=\\\"file\\\"; filename=\\\"x.jsp\\\"\\n"
                + "\\n"
                + "poc-body\\n"
                + "------acmeboundary--\\n";

        String sanitized = HttpRequestSanitizer.sanitizeRaw(escaped);

        // 换行已还原为真实换行：请求行/头部/正文各自成行
        String[] lines = sanitized.split("\r?\n", -1);
        assertEquals("POST /api/resource/file/avatar HTTP/1.1", lines[0]);
        assertEquals("Host: {{host}}", lines[1]);
        // 引号反转义
        assertTrue(sanitized.contains("name=\"file\"; filename=\"x.jsp\""));
        // 修复先于脱敏：Cookie 值按行脱敏，multipart 分隔行不再被一并吞掉
        assertTrue(sanitized.contains("Cookie: " + HttpRequestSanitizer.REDACTED));
        assertFalse(sanitized.contains("cookie-secret"));
        assertTrue(sanitized.contains("------acmeboundary"));
        assertTrue(sanitized.contains("Content-Disposition: form-data"));
    }

    @Test
    void keepsLiteralEscapesWhenRealNewlinesExist() {
        // 混合形态：报文已有真实换行，JSON body 里的字面 \n 是合法转义，不得动
        String raw = "POST /api/x HTTP/1.1\n"
                + "Host: {{host}}\n"
                + "\n"
                + "{\"pattern\":\"a\\nb\"}";

        String sanitized = HttpRequestSanitizer.sanitizeRaw(raw);

        assertTrue(sanitized.contains("{\"pattern\":\"a\\nb\"}"));
        assertFalse(sanitized.contains("\n\n\n"));
    }

    private static String repeat(char value, int count) {
        char[] chars = new char[count];
        Arrays.fill(chars, value);
        return new String(chars);
    }
}
