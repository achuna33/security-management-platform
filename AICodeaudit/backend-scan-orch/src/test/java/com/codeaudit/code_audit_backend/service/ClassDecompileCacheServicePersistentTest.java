package com.codeaudit.code_audit_backend.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * T2/TODO-148：反编译跨扫描持久缓存——内容寻址文件层，同键跨实例（跨扫描/重启）
 * 命中磁盘不再反编译；单参构造（测试/兼容路径）持久层关闭行为不变。
 */
class ClassDecompileCacheServicePersistentTest {

    private static final byte[] CLASS_BYTES = {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 1, 2, 3};

    private static final class CountingService extends ClassDecompileCacheService {
        final AtomicInteger decompileCount = new AtomicInteger();

        CountingService(long maxSize, Path persistentDir) {
            super(maxSize, persistentDir == null ? "" : persistentDir.toString(), 0L, "./uploads");
        }

        @Override
        protected String doDecompile(byte[] classBytes, String entryName) {
            decompileCount.incrementAndGet();
            return "class PersistedSource {}";
        }
    }

    @Test
    void persistentLayerSurvivesFreshInMemoryCache(@TempDir Path tempDir) {
        CountingService first = new CountingService(256L, tempDir);
        assertEquals("class PersistedSource {}",
                first.getOrDecompile("a.zip", "com/foo/Bar.class", CLASS_BYTES,
                        Collections.<String, byte[]>emptyMap()));
        assertEquals(1, first.decompileCount.get(), "首个实例：未命中磁盘，真实反编译并落盘");

        CountingService second = new CountingService(256L, tempDir);
        assertEquals("class PersistedSource {}",
                second.getOrDecompile("a.zip", "com/foo/Bar.class", CLASS_BYTES,
                        Collections.<String, byte[]>emptyMap()));
        assertEquals(0, second.decompileCount.get(), "第二个实例（内存缓存已空）：命中磁盘持久层");
    }

    @Test
    void differentContentMissesDiskAndRedecompiles(@TempDir Path tempDir) {
        CountingService service = new CountingService(256L, tempDir);
        service.getOrDecompile("a.zip", "com/foo/Bar.class", CLASS_BYTES,
                Collections.<String, byte[]>emptyMap());
        byte[] changed = {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 9, 9};
        service.getOrDecompile("a.zip", "com/foo/Bar.class", changed,
                Collections.<String, byte[]>emptyMap());
        assertEquals(2, service.decompileCount.get(), "内容寻址：字节变更必未命中");
    }

    @Test
    void legacyConstructorDisablesPersistentLayer(@TempDir Path tempDir) {
        CountingService legacy = new CountingService(256L, null);
        legacy.getOrDecompile("a.zip", "com/foo/Bar.class", CLASS_BYTES,
                Collections.<String, byte[]>emptyMap());
        assertNull(legacy.persistentLoad("any-key"), "单参构造（测试兼容）不启用持久层");
    }

    @Test
    void nullBytesReturnNullWithoutDecompile(@TempDir Path tempDir) {
        CountingService service = new CountingService(256L, tempDir);
        assertNull(service.getOrDecompile("a.zip", "x", null, Collections.<String, byte[]>emptyMap()));
        assertEquals(0, service.decompileCount.get());
    }
}
