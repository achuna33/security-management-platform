package com.codeaudit.code_audit_backend.utils.archive;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipFile;

import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;

/**
 * 打开 ZIP / JAR / WAR 制品做随机读取（按名字取条目、读内容）：文件名不是 UTF-8 也打得开、取得到。
 *
 * <p>先用 {@link ZipEntryCharsets#ZIP_ENTRY_NAMES} 打开，文件名逐条按「UTF-8 → GB18030」判定。JDK 13 起
 * {@code ZipFile} 按解码后的名字查找条目，到这里就够了。JDK 12 及更早的版本按名字取条目时，会用字符集的
 * 编码器把名字转回字节去比对，宽容字符集转不回 GBK 字节——{@code getEntry}、{@code getInputStream} 都返回
 * null。所以打开后用非 ASCII 的名字回查一遍来识别这种情况：识别到就改用真实的 GB18030 重开（JDK 自带的
 * 编解码互为逆运算，查得到），但只在该包所有名字都能被它原样解出时才接受，否则明确报错，不带着取不到的
 * 条目、或名字已变样的条目往下走。
 *
 * <p>读制品做随机读取一律经由这里或 {@link ArchiveJars#open}，不要直接 new {@code ZipFile}。
 */
public final class ArchiveZips {

    private ArchiveZips() {
    }

    public static ZipFile open(File file) throws IOException {
        return open(file.getPath());
    }

    public static ZipFile open(Path path) throws IOException {
        return open(path.toString());
    }

    public static ZipFile open(String path) throws IOException {
        ZipFile lenient = new ZipFile(path, ZIP_ENTRY_NAMES);
        if (allNamesResolvable(lenient)) {
            return lenient;
        }
        List<String> expectedNames = entryNames(lenient);
        lenient.close();

        ZipFile legacy = null;
        try {
            legacy = new ZipFile(path, ZipEntryCharsets.GB18030);
            if (allNamesResolvable(legacy) && expectedNames.equals(entryNames(legacy))) {
                return legacy;
            }
        } catch (IOException | RuntimeException e) {
            // 解不开或解不出名字：与下面两种情况一并报错
        }
        if (legacy != null) {
            legacy.close();
        }
        throw new ZipException("压缩包文件名无法在当前 Java（" + System.getProperty("java.version")
                + "）下完整识别：包内混有 GBK 与 UTF-8 编码的文件名，或文件名字节已损坏。"
                + "请使用 Java 17 及以上版本运行，或以 UTF-8 文件名重新打包：" + path);
    }

    /** 每个非 ASCII 的名字都能按名字重新取到条目。枚举本身就抛异常（名字解不出）也算取不到。 */
    private static boolean allNamesResolvable(ZipFile zip) {
        try {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                String name = entries.nextElement().getName();
                if (!isAscii(name) && zip.getEntry(name) == null) {
                    return false;
                }
            }
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static List<String> entryNames(ZipFile zip) {
        List<String> names = new ArrayList<>();
        Enumeration<? extends ZipEntry> entries = zip.entries();
        while (entries.hasMoreElements()) {
            names.add(entries.nextElement().getName());
        }
        return names;
    }

    private static boolean isAscii(String name) {
        for (int i = 0; i < name.length(); i++) {
            if (name.charAt(i) >= 0x80) {
                return false;
            }
        }
        return true;
    }
}
