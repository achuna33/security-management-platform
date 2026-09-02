package com.codeaudit.code_audit_backend.utils;

import java.util.concurrent.ConcurrentHashMap;

/**
 * 解析期字符串去重池（线程安全）。
 *
 * <p>调用图解析中，同一个类名 / 方法 id 会被上游各自独立地构造成多个内容相同、
 * 引用不同的 {@link String} 对象（节点 id、关系 callerId、关系 calleeId、各类索引 key 等），
 * 堆中因此躺着同一份内容的多个拷贝。本池让内容相同的字符串共享同一个实例。
 *
 * <p><b>这是纯粹的内存等价变换</b>：{@code equals} / {@code hashCode} / {@code compareTo} /
 * 序列化行为完全不变，仅减少重复对象。调用方无需感知。
 *
 * <p>与 {@link String#intern()} 的区别：intern 会把字符串放进 JVM 全局常量池，
 * 生命周期不受控且难以回收；本池是<b>解析期作用域</b>的普通对象，
 * 随 accumulator / 解析会话一起被 GC 回收。
 *
 * <p>使用约束：只对<b>预期存在重复</b>的字符串调用 {@link #dedup(String)}。
 * 对全局唯一且只出现一次的字符串使用本池是净亏损——池自身的条目开销
 * （约 40 字节）换不回任何拷贝。
 */
public final class ParseStringPool {

    /** 超过该长度的字符串不入池：长字符串通常是代码片段而非标识符，重复率低。 */
    private static final int MAX_POOLED_LENGTH = 512;

    private final ConcurrentHashMap<String, String> pool;

    public ParseStringPool() {
        this(1 << 14);
    }

    public ParseStringPool(int initialCapacity) {
        this.pool = new ConcurrentHashMap<String, String>(Math.max(16, initialCapacity));
    }

    /**
     * 返回与 {@code value} 内容相同的规范实例。
     *
     * @return 首次出现时返回 {@code value} 自身，后续返回先前缓存的同内容实例；
     *         {@code null} 与超长字符串原样返回
     */
    public String dedup(String value) {
        if (value == null || value.isEmpty() || value.length() > MAX_POOLED_LENGTH) {
            return value;
        }
        String existing = pool.putIfAbsent(value, value);
        return existing != null ? existing : value;
    }

    /**
     * 若 {@code value} 是 {@link String} 则去重后返回，否则原样返回。
     * 便于处理 {@code Map<String, Object>} 形态的属性值。
     */
    public Object dedupValue(Object value) {
        return value instanceof String ? dedup((String) value) : value;
    }

    /** 当前池内不同字符串的数量，仅用于观测与测试。 */
    public int size() {
        return pool.size();
    }

    /** 释放池内引用。解析结束后调用，避免池随 accumulator 长期存活。 */
    public void clear() {
        pool.clear();
    }
}
