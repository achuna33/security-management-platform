package com.codeaudit.code_audit_backend.utils.archive;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 读 zip 条目名用的字符集，给 JDK 的 {@code ZipInputStream} 的「指定字符集」构造用：
 * {@code new ZipInputStream(in, ZIP_ENTRY_NAMES)}。随机读取（{@code ZipFile} / {@code JarFile}）不要直接用它，
 * 走 {@link ArchiveZips#open} / {@link ArchiveJars#open}。
 *
 * <p>zip 规范没有规定未打 UTF-8 标志位的条目名用什么编码，JDK 一律按严格 UTF-8 解码，遇到中文 Windows
 * 压缩工具写出的 GBK 文件名直接抛异常（实测：一个含 47 个中文名文件的制品，调用图解析在第一个中文名处
 * 中止，整个扫描失败）。本字符集按固定优先级判定，任何情况都给出一个名字：
 * <ol>
 *   <li>原始字节是合法 UTF-8：按 UTF-8（打了 UTF-8 标志位的条目由 JDK 直接走 UTF-8，不经这里）；</li>
 *   <li>按 GB18030 严格解码（GBK / GB18030 的中文 Windows 文件名）；</li>
 *   <li>都不行：UTF-8 替换字符，并记日志。</li>
 * </ol>
 *
 * <p>为什么随机读取不能只用它：JDK 12 及更早的 {@code ZipFile} 按名字取条目（{@code getEntry}、
 * {@code getInputStream}）时，会用字符集的编码器把名字转回字节去比对。一个名字既可能是 UTF-8 也可能是 GBK
 * 编码出来的，编码器无从判断，GBK 名字就转不回去、取不到。{@code ZipInputStream} 不按名字取，不受影响。
 *
 * <p>已知局限：未打标志位的名字在编码上是有歧义的，这里不读 Info-ZIP Unicode Path 扩展字段（0x7075）。
 * GBK 字节恰好也是合法 UTF-8 的名字（多为单字、双字中文名）会按 UTF-8 解出乱码——与 JDK 现状相同，
 * 不会比修改前更差，但也纠正不了。
 */
public final class ZipEntryCharsets {

    public static final Charset ZIP_ENTRY_NAMES = new ZipEntryNameCharset();

    /** 未打标志位的名字不是合法 UTF-8 时按它解。{@link ArchiveZips} 在旧版 JDK 上也会直接用它重开。 */
    static final Charset GB18030 = Charset.forName("GB18030");
    private static final Logger log = LoggerFactory.getLogger(ZipEntryCharsets.class);
    private static final AtomicLong UNDECODABLE_NAMES = new AtomicLong();

    private ZipEntryCharsets() {
    }

    /** 条目名原始字节 → 名字。JDK 的 zip 读取器每次把一个完整条目名的字节一次性交给解码器。 */
    static String decodeName(byte[] rawName) {
        String utf8 = decodeStrict(rawName, StandardCharsets.UTF_8);
        if (utf8 != null) {
            return utf8;
        }
        String legacy = decodeStrict(rawName, GB18030);
        if (legacy != null) {
            return legacy;
        }
        logUndecodable(rawName);
        return new String(rawName, StandardCharsets.UTF_8);
    }

    /** 严格解码：有非法或不可映射字节返回 null。 */
    private static String decodeStrict(byte[] bytes, Charset charset) {
        CharsetDecoder decoder = charset.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return decoder.decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    /** 按进程记日志，第 1、2、4、8… 个时各记一条：一个制品里可能有成百上千个这种名字。 */
    private static void logUndecodable(byte[] rawName) {
        long seen = UNDECODABLE_NAMES.incrementAndGet();
        if (Long.bitCount(seen) != 1) {
            return;
        }
        log.warn("zip 条目名无法按 UTF-8 / GB18030 解码，已用替换字符代替（累计 {} 个）rawName={}",
                seen, toHex(rawName));
    }

    private static String toHex(byte[] bytes) {
        int limit = Math.min(bytes.length, 128);
        StringBuilder sb = new StringBuilder(limit * 3);
        for (int i = 0; i < limit; i++) {
            if (i > 0) {
                sb.append(' ');
            }
            sb.append(String.format("%02X", bytes[i] & 0xff));
        }
        if (limit < bytes.length) {
            sb.append("…");
        }
        return sb.toString();
    }

    static final class ZipEntryNameCharset extends Charset {

        ZipEntryNameCharset() {
            super("X-CodeAudit-ZipEntryNames", new String[0]);
        }

        @Override
        public boolean contains(Charset cs) {
            return cs == this;
        }

        @Override
        public CharsetDecoder newDecoder() {
            return new ZipEntryNameDecoder(this);
        }

        /** 只用来解码，没有写入的场景；给一个能用的编码器以免调用方空指针。 */
        @Override
        public CharsetEncoder newEncoder() {
            return StandardCharsets.UTF_8.newEncoder();
        }
    }

    /**
     * 整体判定：一个条目名的字节要么整体是 UTF-8、要么整体是 GB18030，不能分段各解各的。
     * 每个字节最多产出一个字符（替换字符也是），所以输出缓冲按 1 字符 / 字节分配总是够用。
     */
    static final class ZipEntryNameDecoder extends CharsetDecoder {

        ZipEntryNameDecoder(Charset cs) {
            super(cs, 1.0f, 1.0f);
        }

        @Override
        protected CoderResult decodeLoop(ByteBuffer in, CharBuffer out) {
            int start = in.position();
            byte[] rawName = new byte[in.remaining()];
            in.get(rawName);
            String name = decodeName(rawName);
            if (out.remaining() < name.length()) {
                in.position(start);
                return CoderResult.OVERFLOW;
            }
            for (int i = 0; i < name.length(); i++) {
                out.put(name.charAt(i));
            }
            return CoderResult.UNDERFLOW;
        }
    }
}
