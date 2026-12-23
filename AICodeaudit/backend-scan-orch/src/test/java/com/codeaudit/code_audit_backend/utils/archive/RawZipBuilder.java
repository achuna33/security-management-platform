package com.codeaudit.code_audit_backend.utils.archive;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.zip.CRC32;

/**
 * 手工拼 zip 字节：名字、标志位、扩展字段都按原始字节写，用来造各种编码形态的条目。
 * 条目一律 STORED（不压缩），需要时带数据描述符。
 */
final class RawZipBuilder {

    static final int FLAG_UTF8 = 0x0800;
    static final int FLAG_DATA_DESCRIPTOR = 0x0008;
    private static final int FLAG_MAX_COMPRESSION = 0x0002;
    private static final int VERSION = 20;
    /** 固定的 DOS 日期时间（非零即可），不随测试运行时间变化。 */
    private static final int DOS_TIME = 0x53C0;
    private static final int DOS_DATE = 0x5AD6;

    private final ByteArrayOutputStream local = new ByteArrayOutputStream();
    private final ByteArrayOutputStream central = new ByteArrayOutputStream();
    private int count;

    /** 标准 UTF-8 条目：名字按 UTF-8 写并打标志位。 */
    RawZipBuilder utf8(String name, byte[] data) throws IOException {
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        return entry(nameBytes, FLAG_UTF8 | FLAG_MAX_COMPRESSION, new byte[0], new byte[0], data);
    }

    /** 旧式条目：名字按给定的原始字节写，不打标志位、不带扩展字段（中文 Windows 压缩工具的常见形态）。 */
    RawZipBuilder legacy(byte[] rawName, byte[] data) throws IOException {
        return entry(rawName, FLAG_MAX_COMPRESSION, new byte[0], new byte[0], data);
    }

    /** 旧式条目 + 本地头与中央目录都带同一个扩展字段。 */
    RawZipBuilder legacy(byte[] rawName, byte[] extra, byte[] data) throws IOException {
        return entry(rawName, FLAG_MAX_COMPRESSION, extra, extra, data);
    }

    RawZipBuilder entry(byte[] name, int flags, byte[] extra, byte[] centralExtra, byte[] data)
            throws IOException {
        boolean dataDescriptor = (flags & FLAG_DATA_DESCRIPTOR) != 0;
        long crc = crc32(data);
        int localHeaderOffset = local.size();

        le32(local, 0x04034b50L);
        le16(local, VERSION);
        le16(local, flags);
        le16(local, 0);
        le16(local, DOS_TIME);
        le16(local, DOS_DATE);
        le32(local, dataDescriptor ? 0 : crc);
        le32(local, dataDescriptor ? 0 : data.length);
        le32(local, dataDescriptor ? 0 : data.length);
        le16(local, name.length);
        le16(local, extra.length);
        local.write(name);
        local.write(extra);
        local.write(data);
        if (dataDescriptor) {
            le32(local, 0x08074b50L);
            le32(local, crc);
            le32(local, data.length);
            le32(local, data.length);
        }

        le32(central, 0x02014b50L);
        le16(central, VERSION);
        le16(central, VERSION);
        le16(central, flags);
        le16(central, 0);
        le16(central, DOS_TIME);
        le16(central, DOS_DATE);
        le32(central, crc);
        le32(central, data.length);
        le32(central, data.length);
        le16(central, name.length);
        le16(central, centralExtra.length);
        le16(central, 0);
        le16(central, 0);
        le16(central, 0);
        le32(central, 0);
        le32(central, localHeaderOffset);
        central.write(name);
        central.write(centralExtra);
        count++;
        return this;
    }

    byte[] build() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(local.toByteArray());
        int centralOffset = out.size();
        out.write(central.toByteArray());
        le32(out, 0x06054b50L);
        le16(out, 0);
        le16(out, 0);
        le16(out, count);
        le16(out, count);
        le32(out, central.size());
        le32(out, centralOffset);
        le16(out, 0);
        return out.toByteArray();
    }

    /** Info-ZIP Unicode Path 扩展字段（0x7075）：版本 + 原始名字的 CRC32 + UTF-8 名字。 */
    static byte[] unicodePathExtra(byte[] rawName, String unicodeName) {
        return unicodePathExtra(rawName, unicodeName, crc32(rawName));
    }

    static byte[] unicodePathExtra(byte[] rawName, String unicodeName, long nameCrc32) {
        byte[] unicode = unicodeName.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        le16(out, 0x7075);
        le16(out, 5 + unicode.length);
        out.write(1);
        le32(out, nameCrc32);
        out.write(unicode, 0, unicode.length);
        return out.toByteArray();
    }

    static long crc32(byte[] data) {
        CRC32 crc = new CRC32();
        crc.update(data);
        return crc.getValue();
    }

    private static void le16(ByteArrayOutputStream out, int value) {
        out.write(value & 0xff);
        out.write((value >>> 8) & 0xff);
    }

    private static void le32(ByteArrayOutputStream out, long value) {
        out.write((int) (value & 0xff));
        out.write((int) ((value >>> 8) & 0xff));
        out.write((int) ((value >>> 16) & 0xff));
        out.write((int) ((value >>> 24) & 0xff));
    }
}
