package com.codeaudit.code_audit_backend.utils;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.IOException;
import java.io.InputStream;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 在 JAR 中查找直接继承指定父类且声明了指定方法的子类 entry。
 * <p>
 * 用于父类未打入包内、子类 override 了该方法时的源码回退定位。
 */
public final class JarSubclassEntryFinder {

    private JarSubclassEntryFinder() {
    }

    /**
     * @param jarFile          已打开的 JAR
     * @param parentClassName  父类全限定名（点分格式）
     * @param methodName       需在子类中声明的方法名；为空时仅匹配直接子类
     * @return 命中的 entry 路径，未找到时返回 {@code null}
     */
    public static String findDirectSubclassWithMethod(ZipFile jarFile, String parentClassName, String methodName)
            throws IOException {
        if (jarFile == null || parentClassName == null || parentClassName.isEmpty()) {
            return null;
        }
        String parentInternal = parentClassName.replace('.', '/');
        boolean requireMethod = methodName != null && !methodName.isEmpty();

        String bestEntry = null;
        Enumeration<? extends ZipEntry> entries = jarFile.entries();
        while (entries.hasMoreElements()) {
            ZipEntry entry = entries.nextElement();
            if (entry.isDirectory() || !entry.getName().endsWith(".class")) {
                continue;
            }
            String name = entry.getName();
            if (name.endsWith(".jar")
                    && (name.startsWith("BOOT-INF/lib/") || name.startsWith("WEB-INF/lib/"))) {
                continue;
            }
            try (InputStream is = jarFile.getInputStream(entry)) {
                ClassReader reader = new ClassReader(is);
                SubclassScanVisitor visitor = new SubclassScanVisitor(parentInternal, methodName, requireMethod);
                reader.accept(visitor, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                if (visitor.isDirectSubclass && visitor.matchesMethodRequirement) {
                    bestEntry = JarClassEntryMatcher.pickShortestEntry(bestEntry, name);
                }
            } catch (Exception ignored) {
                // 跳过无法解析的 entry
            }
        }
        return bestEntry;
    }

    private static final class SubclassScanVisitor extends ClassVisitor {
        private final String parentInternal;
        private final String methodName;
        private final boolean requireMethod;

        boolean isDirectSubclass;
        boolean matchesMethodRequirement;
        private boolean methodFound;

        SubclassScanVisitor(String parentInternal, String methodName, boolean requireMethod) {
            super(Opcodes.ASM9);
            this.parentInternal = parentInternal;
            this.methodName = methodName;
            this.requireMethod = requireMethod;
            this.matchesMethodRequirement = !requireMethod;
        }

        @Override
        public void visit(int version, int access, String name, String signature,
                          String superName, String[] interfaces) {
            isDirectSubclass = parentInternal.equals(superName);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                         String signature, String[] exceptions) {
            if (requireMethod && methodName.equals(name)) {
                methodFound = true;
                matchesMethodRequirement = true;
            }
            return null;
        }

        @Override
        public void visitEnd() {
            if (requireMethod && !methodFound) {
                matchesMethodRequirement = false;
            }
        }
    }
}
