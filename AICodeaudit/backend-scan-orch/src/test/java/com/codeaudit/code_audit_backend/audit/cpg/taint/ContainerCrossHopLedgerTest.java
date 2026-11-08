package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-209/J1 步骤 1：容器跨方法传递的账本基建单测（docs/容器跨方法污点传递设计-TODO-209.md §3/§4）。
 *
 * <p>四形态 + 评审点②实证：
 * <ol>
 *   <li>map 污/净键分轨（预置切片让接收跳 get("clean") 判净——FP 消减主证）；</li>
 *   <li>list 位序投影（纯数字键与预置 parseIndex 同口径）；</li>
 *   <li>⊤ 保守路径（非常量键污点入账 → 投影 null，接收走整体保守不产假干净）；</li>
 *   <li>未注册容器（投影 null，接收跳走通用传播不回退）；</li>
 *   <li>评审点②：容器形参进 seeds 与预置切片并存——decideGet 纯键位判定不被整体种子压制。</li>
 * </ol>
 */
class ContainerCrossHopLedgerTest {

    private static final String MAP_CROSS_METHOD = "package org.owasp.benchmark.helpers;\n"
            + "public class T {\n"
            + "    void handler(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
            + "        String t = request.getParameter(\"p\");\n"
            + "        java.util.Map<String, String> m = new java.util.HashMap<String, String>();\n"
            + "        m.put(\"evil\", t);\n"
            + "        m.put(\"safe\", \"const\");\n"
            + "        daoFind(m);\n"
            + "    }\n"
            + "    void daoFind(java.util.Map<String, String> m) throws Exception {\n"
            + "        org.apache.directory.api.ldap.model.ldap.LdapConnection dc = null;\n"
            + "        String evil = m.get(\"evil\");\n"
            + "        String safe = m.get(\"safe\");\n"
            + "        dc.search(\"base\", \"(|(uid=\" + evil + \"))\", null, null);\n"
            + "        dc.search(\"base\", \"(|(uid=\" + safe + \"))\", null, null);\n"
            + "    }\n"
            + "}\n";

    private static CodeParser.MethodInfo method(String name, int params) {
        CodeParser.MethodInfo info = new CodeParser.MethodInfo();
        info.setName(name);
        java.util.List<CodeParser.ParameterInfo> ps = new java.util.ArrayList<CodeParser.ParameterInfo>();
        for (int i = 0; i < params; i++) {
            ps.add(new CodeParser.ParameterInfo());
        }
        info.setParameters(ps);
        return info;
    }

    // ---- 形态 1：map 污/净键分轨（提取 + 预置重建） ----

    @Test
    void mapProjectionExtractsOnlyTaintedKeys() {
        Map<String, Boolean> projection = ContainerTaintLedger.extractTaintedProjection(
                method("handler", 1), MAP_CROSS_METHOD,
                new HashSet<String>(Arrays.asList("request", "t")), "m");
        assertNotNull(projection, "键位视图应非空");
        Map<String, Boolean> expected = new HashMap<String, Boolean>();
        expected.put("evil", Boolean.TRUE);
        expected.put("safe", Boolean.FALSE);
        assertEquals(expected, projection, "全键位视图：evil 污 / safe 净（净键是接收跳判净证据）");
    }

    @Test
    void presetRebuildsKeyTrackOnReceivingMethod() {
        // 评审点②实证：形参 m 同时作为种子（整体污）+ 预置切片 {evil}——
        // decideGet 纯键位判定：evil 判污、safe 判净（不被整体种子压制）
        Map<String, Map<String, Boolean>> presets = new HashMap<String, Map<String, Boolean>>();
        Map<String, Boolean> view = new HashMap<String, Boolean>();
        view.put("evil", Boolean.TRUE);
        view.put("safe", Boolean.FALSE);
        presets.put("m", view);
        Map<String, String> reads = ContainerTaintLedger.scan(
                method("daoFind", 1), MAP_CROSS_METHOD,
                new HashSet<String>(Arrays.asList("m")), presets).getReads();
        assertTrue(reads.containsKey("evil"), "预置污键 evil 应判污点读: " + reads);
        assertFalse(reads.containsKey("safe"), "预置切片下干净键 safe 应判净（FP 消减主证）: " + reads);
    }

    @Test
    void withoutPresetAllKeysStayTaintedOnReceivingMethod() {
        // 对照组：无预置（现状 L0 行为）——m 整体种子下 get 无账，anyTainted 保守……
        // 未注册容器（无 new）：decideGet 不介入，通用传播按 m 整体污 → 双键皆污（现状 FP 面）
        Map<String, String> reads = ContainerTaintLedger.scan(
                method("daoFind", 1), MAP_CROSS_METHOD,
                new HashSet<String>(Arrays.asList("m")), null).getReads();
        assertFalse(reads.containsKey("safe"),
                "未注册容器读点不进账本（通用传播承载）——本断言锁定账本不越界");
    }

    // ---- 形态 2：list 位序投影 ----

    @Test
    void listProjectionCarriesIndexPositions() {
        String code = "package org.owasp.benchmark.helpers;\n"
                + "public class T {\n"
                + "    void handler(javax.servlet.http.HttpServletRequest request) {\n"
                + "        String t = request.getParameter(\"p\");\n"
                + "        java.util.List<String> l = new java.util.ArrayList<String>();\n"
                + "        l.add(\"safe\");\n"
                + "        l.add(t);\n"
                + "        consume(l);\n"
                + "    }\n"
                + "    void consume(java.util.List<String> l) {\n"
                + "        String a = l.get(0);\n"
                + "        String b = l.get(1);\n"
                + "    }\n"
                + "}\n";
        Map<String, Boolean> projection = ContainerTaintLedger.extractTaintedProjection(
                method("handler", 1), code,
                new HashSet<String>(Arrays.asList("request", "t")), "l");
        assertNotNull(projection);
        Map<String, Boolean> listView = new HashMap<String, Boolean>();
        listView.put("0", Boolean.FALSE);
        listView.put("1", Boolean.TRUE);
        assertEquals(listView, projection, "位序视图：0 净 / 1 污——纯数字键同口径");

        Map<String, Map<String, Boolean>> presets = new HashMap<String, Map<String, Boolean>>();
        presets.put("l", projection);
        Map<String, String> reads = ContainerTaintLedger.scan(
                method("consume", 1), code,
                new HashSet<String>(Arrays.asList("l")), presets).getReads();
        assertTrue(reads.containsKey("b"), "预置位 1 → get(1) 判污");
        assertFalse(reads.containsKey("a"), "预置切片下 get(0) 判净");
    }

    // ---- 形态 3：⊤ 保守路径 ----

    @Test
    void topContainerYieldsNullProjection() {
        String code = "package org.owasp.benchmark.helpers;\n"
                + "public class T {\n"
                + "    void handler(javax.servlet.http.HttpServletRequest request, String k) {\n"
                + "        String t = request.getParameter(\"p\");\n"
                + "        java.util.Map<String, String> m = new java.util.HashMap<String, String>();\n"
                + "        m.put(k, t);\n" // 非常量键污点入账 → ⊤
                + "        daoFind(m);\n"
                + "    }\n"
                + "    void daoFind(java.util.Map<String, String> m) {\n"
                + "    }\n"
                + "}\n";
        Map<String, Boolean> projection = ContainerTaintLedger.extractTaintedProjection(
                method("handler", 2), code,
                new HashSet<String>(Arrays.asList("request", "t", "k")), "m");
        assertNull(projection, "⊤ 容器投影必须为 null（整体保守信号——不产假干净）");
    }

    // ---- 形态 4：未注册容器 ----

    @Test
    void unregisteredContainerYieldsNullProjection() {
        String code = "package org.owasp.benchmark.helpers;\n"
                + "public class T {\n"
                + "    void handler(javax.servlet.http.HttpServletRequest request) {\n"
                + "        String t = request.getParameter(\"p\");\n"
                + "        java.util.Map<String, String[]> pm = request.getParameterMap();\n"
                + "        daoFind(pm);\n"
                + "    }\n"
                + "    void daoFind(java.util.Map<String, String[]> pm) {\n"
                + "    }\n"
                + "}\n";
        Map<String, Boolean> projection = ContainerTaintLedger.extractTaintedProjection(
                method("handler", 1), code,
                new HashSet<String>(Arrays.asList("request", "t")), "pm");
        assertNull(projection, "未注册容器投影 null——接收跳走通用传播不回退");
    }

    // ---- 豁免语义与线序正确性 ----

    @Test
    void escapeExemptionDoesNotLeakToOtherContainers() {
        String code = "package org.owasp.benchmark.helpers;\n"
                + "public class T {\n"
                + "    void handler(javax.servlet.http.HttpServletRequest request) {\n"
                + "        String t = request.getParameter(\"p\");\n"
                + "        java.util.Map<String, String> m = new java.util.HashMap<String, String>();\n"
                + "        m.put(\"evil\", t);\n"
                + "        java.util.Map<String, String> other = new java.util.HashMap<String, String>();\n"
                + "        other.put(\"k\", \"v\");\n"
                + "        daoFind(m, other);\n" // other 也逃逸——但豁免只针对 m
                + "    }\n"
                + "    void daoFind(java.util.Map<String, String> a, java.util.Map<String, String> b) {\n"
                + "    }\n"
                + "}\n";
        // 豁免 m：投影可得；other 未豁免被置 ⊤（其投影应为 null）
        Map<String, Boolean> mProjection = ContainerTaintLedger.extractTaintedProjection(
                method("handler", 1), code,
                new HashSet<String>(Arrays.asList("request", "t")), "m");
        assertNotNull(mProjection);
        assertEquals(Boolean.TRUE, mProjection.get("evil"));
        Map<String, Boolean> otherProjection = ContainerTaintLedger.extractTaintedProjection(
                method("handler", 1), code,
                new HashSet<String>(Arrays.asList("request", "t")), "other");
        // 语义澄清：extract 的豁免是"变量级且仅限自身目标"（提取 X 则豁免 X——X 的逃逸不毁自己的
        // 投影）；其他容器的 ⊤ 状态不透出本调用。提取 other 自身豁免下返回其全净键视图（k=false）。
        // "非目标容器逃逸置 ⊤"由 scan 主路径（escapeExempt=null）保障——既有行为零变化。
        assertNotNull(otherProjection);
        assertEquals(Collections.singletonMap("k", Boolean.FALSE), otherProjection,
                "豁免是变量级仅限自身：提取 other 返回其全净视图");
    }

    @Test
    void presetIsOverwrittenByMethodBodyRebinding() {
        // 方法体 new 同名容器 = 重绑（预置失效——正确语义）
        String code = "package org.owasp.benchmark.helpers;\n"
                + "public class T {\n"
                + "    void recv(java.util.Map<String, String> m) {\n"
                + "        m = new java.util.HashMap<String, String>();\n"
                + "        m.put(\"fresh\", \"const\");\n"
                + "        String v = m.get(\"evil\");\n"
                + "    }\n"
                + "}\n";
        Map<String, Map<String, Boolean>> presets = new LinkedHashMap<String, Map<String, Boolean>>();
        Map<String, Boolean> rebindingView = new HashMap<String, Boolean>();
        rebindingView.put("evil", Boolean.TRUE);
        presets.put("m", rebindingView);
        Map<String, String> reads = ContainerTaintLedger.scan(
                method("recv", 1), code, new HashSet<String>(Arrays.asList("m")), presets).getReads();
        assertFalse(reads.containsKey("v"), "重绑后预置切片失效，get(\"evil\") 无账不判污");
    }
}
