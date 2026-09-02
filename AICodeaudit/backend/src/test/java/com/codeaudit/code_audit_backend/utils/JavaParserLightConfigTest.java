package com.codeaudit.code_audit_backend.utils;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.MethodCallExpr;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 验证「轻量 ParserConfiguration」（方案 §2.6）不会破坏行号信息。
 *
 * <p>{@code setStoreTokens(false)} 会让 {@code getTokenRange()} 变空，但本项目多处
 * （如 CallSiteLineLocator、各检测器）依赖 {@code Node.getRange()} 取行号。
 * 本用例锁定：关闭 token 存储与注释挂载后，<b>行号仍然准确</b>，
 * 从而证明该优化对现有功能无损。
 */
class JavaParserLightConfigTest {

    private static final String SOURCE =
            "package demo;\n"                       // 1
            + "\n"                                  // 2
            + "// 一行注释\n"                        // 3
            + "public class Foo {\n"                // 4
            + "    /** javadoc */\n"                // 5
            + "    void bar() {\n"                  // 6
            + "        System.out.println(\"x\");\n" // 7
            + "    }\n"                             // 8
            + "}\n";                                // 9

    /**
     * 轻量配置：<b>只关注释挂载，保留 token</b>。
     *
     * <p>实测（见 {@link #storeTokensFalseBreaksLineNumbers}）：JavaParser 3.25.8 中
     * {@code setStoreTokens(false)} 会让 {@code getRange()} 一并失效——range 派生自 tokenRange。
     * 本项目大量依赖行号（CallSiteLineLocator、各检测器定位），因此
     * <b>storeTokens 必须保持开启</b>，否则属于功能回归。
     */
    private static ParserConfiguration light() {
        return new ParserConfiguration()
                .setAttributeComments(false);
    }

    private static CompilationUnit parse(ParserConfiguration cfg) {
        ParseResult<CompilationUnit> result = new JavaParser(cfg).parse(SOURCE);
        assertTrue(result.isSuccessful(), "解析应成功");
        assertTrue(result.getResult().isPresent());
        return result.getResult().get();
    }

    @Test
    void lightConfigStillReportsAccurateLineNumbers() {
        CompilationUnit cu = parse(light());

        MethodDeclaration bar = cu.findAll(MethodDeclaration.class).get(0);
        assertTrue(bar.getRange().isPresent(), "关闭 storeTokens 后 getRange() 仍应可用");
        assertEquals(6, bar.getRange().get().begin.line, "方法起始行");

        List<MethodCallExpr> calls = cu.findAll(MethodCallExpr.class);
        assertEquals(1, calls.size());
        assertTrue(calls.get(0).getRange().isPresent());
        assertEquals(7, calls.get(0).getRange().get().begin.line, "调用点行号");
    }

    @Test
    void lightConfigMatchesDefaultConfigLineNumbers() {
        CompilationUnit defaultCu = parse(new ParserConfiguration());
        CompilationUnit lightCu = parse(light());

        List<MethodCallExpr> defaultCalls = defaultCu.findAll(MethodCallExpr.class);
        List<MethodCallExpr> lightCalls = lightCu.findAll(MethodCallExpr.class);
        assertEquals(defaultCalls.size(), lightCalls.size(), "调用点数量应一致");
        for (int i = 0; i < defaultCalls.size(); i++) {
            assertEquals(
                    defaultCalls.get(i).getRange().get().begin.line,
                    lightCalls.get(i).getRange().get().begin.line,
                    "第 " + i + " 个调用点行号应与默认配置一致");
            assertEquals(
                    defaultCalls.get(i).toString(),
                    lightCalls.get(i).toString(),
                    "第 " + i + " 个调用点文本应与默认配置一致");
        }
    }

    @Test
    void lightConfigDropsCommentsButKeepsTokens() {
        CompilationUnit lightCu = parse(light());
        // 注释不再挂载到 AST（省内存的来源）
        assertTrue(lightCu.getAllContainedComments().isEmpty(), "轻量配置不应挂载注释");
        // token 必须保留，否则行号失效
        assertTrue(lightCu.getTokenRange().isPresent(), "必须保留 token 以维持行号可用");

        // 对照：默认配置会挂载注释
        CompilationUnit defaultCu = parse(new ParserConfiguration());
        assertFalse(defaultCu.getAllContainedComments().isEmpty());
    }

    /**
     * 反向锁定：记录 {@code setStoreTokens(false)} 的真实后果，
     * 防止后续有人「顺手」把它加回轻量配置。
     */
    @Test
    void storeTokensFalseBreaksLineNumbers() {
        ParserConfiguration noTokens = new ParserConfiguration().setStoreTokens(false);
        CompilationUnit cu = parse(noTokens);
        MethodDeclaration bar = cu.findAll(MethodDeclaration.class).get(0);
        assertFalse(bar.getRange().isPresent(),
                "JavaParser 3.25.8: storeTokens=false 会使 getRange() 失效——因此不可采用");
    }
}
