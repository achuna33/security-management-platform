package com.codeaudit.code_audit_backend.utils;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParserConfiguration;

/**
 * 统一的 {@link JavaParser} 工厂（内存优化阶段 2 / 方案 §2.6）。
 *
 * <p>全仓原有 18 处 {@code new JavaParser()} 均使用默认配置，会把源码注释解析并挂载到 AST。
 * 本项目没有任何代码读取注释（已核查：无 {@code getComment} / {@code getAllContainedComments}
 * / {@code getOrphanComments} 调用），这部分对象纯属开销。
 *
 * <p><b>关于 storeTokens——实测结论，勿改</b>：
 * JavaParser 3.25.8 中 {@code setStoreTokens(false)} 会连带使 {@code Node.getRange()} 失效
 * （range 派生自 tokenRange）。本项目大量依赖行号（{@code CallSiteLineLocator}、各检测器
 * 定位漏洞行），关闭 token 属于<b>功能回归</b>，因此这里<b>保留 token 存储</b>。
 * 该结论由 {@code JavaParserLightConfigTest} 用例锁定，改动前请先看那组测试。
 */
public final class JavaParsers {

    /** 关闭注释挂载；保留 token（行号依赖）。ParserConfiguration 本身无状态共享风险。 */
    private static final ParserConfiguration LIGHT = new ParserConfiguration()
            .setAttributeComments(false);

    private JavaParsers() {
    }

    /**
     * 创建一个不挂载注释的解析器。
     *
     * <p>{@link JavaParser} 实例<b>非线程安全</b>，因此每次返回新实例，
     * 仅共享不可变的 {@link ParserConfiguration}。
     */
    public static JavaParser light() {
        return new JavaParser(LIGHT);
    }
}
