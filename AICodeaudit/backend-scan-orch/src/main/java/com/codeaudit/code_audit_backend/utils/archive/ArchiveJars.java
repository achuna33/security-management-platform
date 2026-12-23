package com.codeaudit.code_audit_backend.utils.archive;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 打开 JAR / ZIP 制品，条目名不会因为不是 UTF-8 而打不开。
 *
 * <p>先按 JDK 的 {@link JarFile} 打开，行为与直接 {@code new JarFile} 完全一致（含多版本 jar 按运行时
 * 版本取条目的语义）。{@code JarFile} 没有指定字符集的构造器，遇到中文 Windows 压缩工具写出的 GBK 文件名
 * 会打不开（{@code ZipException: invalid CEN header}），这时退回 {@link ArchiveZips#open}。
 *
 * <p>返回类型是 {@link ZipFile}：{@code JarFile} 本就是它的子类，今天打得开的包拿到的仍是 {@code JarFile}。
 * 调用方把条目当 {@link ZipEntry} 用、按 {@link ZipFile#getEntry(String)} 取条目即可（与 getJarEntry 同义）。
 * 读制品一律经由这里（原 {@code JarFile} 的用法）或 {@link ArchiveZips#open}（原 {@code ZipFile} 的用法），
 * 不要直接 new {@code JarFile} / {@code ZipFile}。
 */
public final class ArchiveJars {

    private ArchiveJars() {
    }

    public static ZipFile open(File file) throws IOException {
        return open(file.getPath());
    }

    public static ZipFile open(Path path) throws IOException {
        return open(path.toString());
    }

    public static ZipFile open(String path) throws IOException {
        JarFile jar = null;
        try {
            jar = new JarFile(path);
            // 新版 JDK 在打开时就校验条目名，JDK 8 要到遍历条目时才解码（之后按名字也查不到）：
            // 先把名字过一遍，确认这个包确实能按 UTF-8 读
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                entries.nextElement();
            }
            return jar;
        } catch (IOException | RuntimeException e) {
            if (jar != null) {
                try {
                    jar.close();
                } catch (IOException ignored) {
                    // 关闭失败不影响降级
                }
            }
            return ArchiveZips.open(path);
        }
    }
}
