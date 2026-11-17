package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SourceTextDecoder 严格解码链的行为锚定：UTF-8 / GBK(GB18030) / BOM / 宽松回落。
 * GBK 用例对齐真实缺陷：dedecms-gbk 源码在查看器中被硬编码 UTF-8 解码固化为 U+FFFD。
 */
class SourceTextDecoderTest {

    private static final String CHINESE_SNIPPET =
            "// 返回结果\nShowMsg('增加数据失败，请检查数据是否完整！', $gourl);";

    @Test
    void decodeUtf8Strict() {
        byte[] bytes = CHINESE_SNIPPET.getBytes(StandardCharsets.UTF_8);
        SourceTextDecoder.DecodedText decoded = SourceTextDecoder.decode(bytes);
        assertEquals("UTF-8", decoded.charsetName);
        assertEquals(CHINESE_SNIPPET, decoded.text);
    }

    @Test
    void decodeGbkFallsBackToGb18030() {
        byte[] bytes = CHINESE_SNIPPET.getBytes(Charset.forName("GBK"));
        SourceTextDecoder.DecodedText decoded = SourceTextDecoder.decode(bytes);
        assertEquals("GB18030", decoded.charsetName);
        assertEquals(CHINESE_SNIPPET, decoded.text);
    }

    @Test
    void decodeUtf8Bom() {
        byte[] bytes = new byte[3 + CHINESE_SNIPPET.getBytes(StandardCharsets.UTF_8).length];
        bytes[0] = (byte) 0xEF;
        bytes[1] = (byte) 0xBB;
        bytes[2] = (byte) 0xBF;
        System.arraycopy(CHINESE_SNIPPET.getBytes(StandardCharsets.UTF_8), 0, bytes, 3, bytes.length - 3);
        SourceTextDecoder.DecodedText decoded = SourceTextDecoder.decode(bytes);
        assertEquals("UTF-8-BOM", decoded.charsetName);
        assertEquals(CHINESE_SNIPPET, decoded.text);
    }

    @Test
    void decodeUtf16Bom() {
        byte[] bytes = CHINESE_SNIPPET.getBytes(StandardCharsets.UTF_16LE);
        // withBOM() 等价于 Java "UnicodeLittle"：FF FE 前缀 + UTF-16LE 字节
        byte[] withBom = new byte[2 + bytes.length];
        withBom[0] = (byte) 0xFF;
        withBom[1] = (byte) 0xFE;
        System.arraycopy(bytes, 0, withBom, 2, bytes.length);
        SourceTextDecoder.DecodedText decoded = SourceTextDecoder.decode(withBom);
        assertEquals("UTF-16LE-BOM", decoded.charsetName);
        assertEquals(CHINESE_SNIPPET, decoded.text);
    }

    @Test
    void decodeReturnsNullWhenNeitherUtf8NorGb18030() {
        // 0x81 后跟 0x39：GB18030 双字节第二字节须 ≥0x40，UTF-8 亦非法——两链皆失败
        // （注意 0x81 后跟普通 ASCII 字母恰是合法 GBK 双字节，不能用作反例）
        byte[] bytes = new byte[] {'a', 'b', (byte) 0x81, '9'};
        assertNull(SourceTextDecoder.decode(bytes));
    }

    @Test
    void decodeLenientFallsBackToUtf8Replacement() {
        byte[] bytes = new byte[] {'a', 'b', (byte) 0x81, '9'};
        SourceTextDecoder.DecodedText decoded = SourceTextDecoder.decodeLenient(bytes);
        assertEquals("UTF-8-REPLACEMENT", decoded.charsetName);
        // 不可解码字节替换为 U+FFFD，可解码前缀保留——查看器口径必须始终有文本可展示
        assertTrue(decoded.text.startsWith("ab"));
        assertTrue(decoded.text.contains("\uFFFD"));
    }

    @Test
    void decodeEmptyAndNull() {
        assertEquals("", SourceTextDecoder.decode(new byte[0]).text);
        assertNull(SourceTextDecoder.decode(null));
        assertEquals("", SourceTextDecoder.decodeLenient(null).text);
    }

    @Test
    void startsWithBytePrefix() {
        assertTrue(SourceTextDecoder.startsWith(
                new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, 'x'},
                new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF}));
        assertTrue(!SourceTextDecoder.startsWith(new byte[] {1, 2}, new byte[] {1, 2, 3}));
        assertTrue(!SourceTextDecoder.startsWith(null, new byte[] {1}));
    }
}
