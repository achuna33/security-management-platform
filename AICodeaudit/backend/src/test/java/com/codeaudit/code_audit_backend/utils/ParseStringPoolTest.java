package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

class ParseStringPoolTest {

    @Test
    void dedupReturnsSameInstanceForEqualContent() {
        ParseStringPool pool = new ParseStringPool();

        String first = new String("com.foo.Bar.baz()V");
        String second = new String("com.foo.Bar.baz()V");
        assertNotSame(first, second, "前置条件：两个内容相同但引用不同的字符串");

        assertSame(first, pool.dedup(first));
        assertSame(first, pool.dedup(second), "内容相同应收敛到同一实例");
        assertEquals(1, pool.size());
    }

    @Test
    void dedupPreservesContentExactly() {
        ParseStringPool pool = new ParseStringPool();

        String[] samples = {
                "com.foo.Bar",
                "1com.foo.Bar.baz(Ljava/lang/String;)V",
                "中文类名",
                "a",
        };
        for (String sample : samples) {
            assertEquals(sample, pool.dedup(new String(sample)), "去重不得改变内容");
        }
    }

    @Test
    void dedupPassesThroughNullEmptyAndOverlongValues() {
        ParseStringPool pool = new ParseStringPool();

        assertNull(pool.dedup(null));

        String empty = "";
        assertSame(empty, pool.dedup(empty));

        StringBuilder overlong = new StringBuilder();
        for (int i = 0; i < 600; i++) {
            overlong.append('x');
        }
        String longValue = overlong.toString();
        assertSame(longValue, pool.dedup(longValue), "超长字符串不入池，原样返回");

        assertEquals(0, pool.size(), "以上三类都不应占用池条目");
    }

    @Test
    void dedupValueOnlyTouchesStrings() {
        ParseStringPool pool = new ParseStringPool();

        Integer boxed = Integer.valueOf(42);
        assertSame(boxed, pool.dedupValue(boxed));

        String pooled = pool.dedup("shared");
        assertSame(pooled, pool.dedupValue(new String("shared")));
    }

    @Test
    void dedupIsThreadSafeAndConvergesToOneInstance() throws Exception {
        final ParseStringPool pool = new ParseStringPool();
        final int threads = 8;
        final int perThread = 500;

        ExecutorService executor = Executors.newFixedThreadPool(threads);
        try {
            List<Future<List<String>>> futures = new ArrayList<Future<List<String>>>();
            for (int t = 0; t < threads; t++) {
                futures.add(executor.submit(new Callable<List<String>>() {
                    @Override
                    public List<String> call() {
                        List<String> seen = new ArrayList<String>(perThread);
                        for (int i = 0; i < perThread; i++) {
                            seen.add(pool.dedup(new String("com.foo.Shared.method()V")));
                        }
                        return seen;
                    }
                }));
            }

            String canonical = null;
            for (Future<List<String>> future : futures) {
                for (String value : future.get(30, TimeUnit.SECONDS)) {
                    if (canonical == null) {
                        canonical = value;
                    }
                    assertSame(canonical, value, "并发下所有线程应拿到同一实例");
                }
            }
            assertEquals(1, pool.size());
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void clearReleasesPooledReferences() {
        ParseStringPool pool = new ParseStringPool();
        pool.dedup("a");
        pool.dedup("b");
        assertEquals(2, pool.size());

        pool.clear();
        assertEquals(0, pool.size());
    }
}
