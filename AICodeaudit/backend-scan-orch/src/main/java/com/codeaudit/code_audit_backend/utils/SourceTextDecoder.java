package com.codeaudit.code_audit_backend.utils;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * 源码/归档文本条目的字节解码器：BOM 识别 → 严格 UTF-8 → 严格 GB18030 回落。
 *
 * <p>与直接 {@code new String(bytes, UTF_8)} 的区别在于严格解码（REPORT 策略）：
 * GBK 编码的历史工程源码（如 dedecms-gbk）按 UTF-8 宽松解码会把中文注释/字符串
 * 固化为 U+FFFD 替换符（不可逆丢字），严格链在 UTF-8 失败后回落 GB18030
 * （GBK 超集）即可拿到正确文本。扫描轨道与查看器轨道共用此实现，
 * 避免两边解码口径漂移（此前查看器硬编码 UTF-8，GBK 源码在审计页全部显示乱码）。</p>
 */
public final class SourceTextDecoder {

    /** 解码结果：文本 + 实际命中的字符集名（"UTF-8" / "GB18030" / "UTF-8-BOM" 等）。 */
    public static final class DecodedText {
        public final String text;
        public final String charsetName;

        public DecodedText(String text, String charsetName) {
            this.text = text;
            this.charsetName = charsetName;
        }
    }

    private SourceTextDecoder() {
    }

    /**
     * 严格解码：BOM → UTF-8 → GB18030，全部失败返回 null（调用方决定跳过或降级）。
     */
    public static DecodedText decode(byte[] bytes) {
        if (bytes == null) {
            return null;
        }
        if (bytes.length == 0) {
            return new DecodedText("", "UTF-8");
        }
        if (startsWith(bytes, new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF})) {
            return decodeStrict(bytes, 3, StandardCharsets.UTF_8, "UTF-8-BOM");
        }
        if (startsWith(bytes, new byte[] {(byte) 0xFF, (byte) 0xFE})) {
            return decodeStrict(bytes, 2, StandardCharsets.UTF_16LE, "UTF-16LE-BOM");
        }
        if (startsWith(bytes, new byte[] {(byte) 0xFE, (byte) 0xFF})) {
            return decodeStrict(bytes, 2, StandardCharsets.UTF_16BE, "UTF-16BE-BOM");
        }
        DecodedText utf8 = decodeStrict(bytes, 0, StandardCharsets.UTF_8, "UTF-8");
        if (utf8 != null) {
            return utf8;
        }
        return decodeStrict(bytes, 0, Charset.forName("GB18030"), "GB18030");
    }

    /**
     * 查看器口径的宽松解码：严格链全部失败（既非 UTF-8 也非 GB18030 的罕见字节序列）
     * 时回落 UTF-8 替换解码（产生 U+FFFD），保证任何字节序列都能得到可展示文本。
     */
    public static DecodedText decodeLenient(byte[] bytes) {
        if (bytes == null) {
            return new DecodedText("", "UTF-8");
        }
        DecodedText decoded = decode(bytes);
        if (decoded != null) {
            return decoded;
        }
        return new DecodedText(new String(bytes, StandardCharsets.UTF_8), "UTF-8-REPLACEMENT");
    }

    private static DecodedText decodeStrict(byte[] bytes, int offset, Charset charset, String charsetName) {
        if (offset >= bytes.length) {
            return new DecodedText("", charsetName);
        }
        CharsetDecoder decoder = charset.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            CharBuffer decoded = decoder.decode(ByteBuffer.wrap(bytes, offset, bytes.length - offset));
            return new DecodedText(decoded.toString(), charsetName);
        } catch (CharacterCodingException ignored) {
            return null;
        }
    }

    /** 字节序列前缀匹配（BOM 判定等场景共用）。 */
    public static boolean startsWith(byte[] bytes, byte[] prefix) {
        if (bytes == null || prefix == null || bytes.length < prefix.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if (bytes[i] != prefix[i]) {
                return false;
            }
        }
        return true;
    }
}
