package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 深审请求包归一化单测：只补形态（HTTP 版本 / Host 占位 / CRLF），不把非报文文本改写成报文。
 */
class HttpRequestPacketNormalizerTest {

    @Test
    void 缺版本缺Host_补版本与占位并换行统一为CRLF() {
        // 项目 226 深审结果真实形态：请求行无 HTTP 版本、无 Host、LF 换行
        HttpRequestPacketNormalizer.Result result = HttpRequestPacketNormalizer.normalize(
                "POST /api/admin/orders/close?id=1\nAuthorization: Bearer abc.def.ghi\n");

        assertEquals("POST /api/admin/orders/close?id=1 HTTP/1.1\r\n"
                + "Host: {{host}}\r\n"
                + "Authorization: Bearer abc.def.ghi\r\n", result.getText());
        assertEquals(Arrays.asList(HttpRequestPacketNormalizer.ADJUST_VERSION,
                HttpRequestPacketNormalizer.ADJUST_HOST, HttpRequestPacketNormalizer.ADJUST_CRLF),
                result.getAdjustments());
        // 补版本后请求行可被路由一致性校验解析（此前缺版本时整段跳过）
        assertEquals("/api/admin/orders/close",
                PocRouteConsistency.parseRequestLine(result.getText()).getPath());
    }

    @Test
    void 报文完整时原样返回且不记调整() {
        String raw = "GET /api/member/wallet/transfer?toUid=1001 HTTP/1.1\r\nHost: target\r\n\r\n{\"a\":1}";
        HttpRequestPacketNormalizer.Result result = HttpRequestPacketNormalizer.normalize(raw);

        assertEquals(raw, result.getText());
        assertTrue(result.getAdjustments().isEmpty());
    }

    @Test
    void 已有Host不重复补_大小写与正文Host文本() {
        String lower = "DELETE /api/x/1 HTTP/1.1\nhost: h.example\n\n";
        // 小写 host: 头已存在不重复补；尾部空行（空正文分隔行）原样保留
        assertEquals("DELETE /api/x/1 HTTP/1.1\r\nhost: h.example\r\n\r\n",
                HttpRequestPacketNormalizer.normalize(lower).getText());
        // 正文里的 "Host:" 文本不是 Host 头——仍需补占位
        HttpRequestPacketNormalizer.Result bodyHost = HttpRequestPacketNormalizer.normalize(
                "POST /api/x HTTP/1.1\nContent-Length: 5\n\nHost: not-a-header");
        assertTrue(bodyHost.getText().startsWith("POST /api/x HTTP/1.1\r\nHost: {{host}}\r\nContent-Length: 5\r\n"));
        assertTrue(bodyHost.getAdjustments().contains(HttpRequestPacketNormalizer.ADJUST_HOST));
    }

    @Test
    void 首行不是请求行_原样返回不改写() {
        for (String raw : new String[]{
                "curl -X POST http://target.invalid/api/admin/orders/close?id=1",
                "先用普通会员账号登录，再调用：POST /api/admin/orders/close?id=1 HTTP/1.1\nHost: h",
                "POST http://target.invalid/api/x?id=1",
                "POST /api/x?id=1 Authorization: Bearer abc.def.ghi"}) {
            HttpRequestPacketNormalizer.Result result = HttpRequestPacketNormalizer.normalize(raw);
            assertEquals(raw, result.getText(), raw);
            assertTrue(result.getAdjustments().isEmpty(), raw);
        }
    }

    @Test
    void 空白输入返回null() {
        assertNull(HttpRequestPacketNormalizer.normalize(null));
        assertNull(HttpRequestPacketNormalizer.normalize("  \n "));
    }

    @Test
    void 首部空行去除_尾部与正文中间空行保留() {
        HttpRequestPacketNormalizer.Result result = HttpRequestPacketNormalizer.normalize(
                "\n\nGET /a HTTP/1.1\nHost: h\n\nbody\n\n\n");
        assertEquals("GET /a HTTP/1.1\r\nHost: h\r\n\r\nbody\r\n\r\n\r\n", result.getText());
        assertEquals(Collections.singletonList(HttpRequestPacketNormalizer.ADJUST_CRLF),
                result.getAdjustments());
    }
}
