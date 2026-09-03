package com.codeaudit.code_audit_backend.utils;

import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 未解析变量占位符残片过滤：Dify 回复模板引用未执行分支变量时，
 * answer 会混入「节点ID.变量名」残片（如 1788001000007.json_text1776752651592.text），
 * 必须整段丢弃，避免污染对话正文与 aiAuditResult。
 */
class DifyStreamClientSelectorResidueTest {

    @Test
    void recognizesConcatenatedSelectorResidue() {
        assertTrue(DifyStreamClient.isUnresolvedSelectorResidue("1788001000007.json_text1776752651592.text"));
        assertTrue(DifyStreamClient.isUnresolvedSelectorResidue("1788001000007.json_text"));
        assertTrue(DifyStreamClient.isUnresolvedSelectorResidue("  1776752651592.text  "));
    }

    @Test
    void keepsNormalAnswerText() {
        assertFalse(DifyStreamClient.isUnresolvedSelectorResidue("{\"is_vulnerable\": \"不是漏洞！\"}"));
        assertFalse(DifyStreamClient.isUnresolvedSelectorResidue("普通中文回答"));
        // 版本号/文件名等短数字点号组合不是 13 位节点 ID 残片
        assertFalse(DifyStreamClient.isUnresolvedSelectorResidue("v1.2.3"));
        assertFalse(DifyStreamClient.isUnresolvedSelectorResidue("1788001000007.json_text 后跟正文"));
        assertFalse(DifyStreamClient.isUnresolvedSelectorResidue(""));
        assertFalse(DifyStreamClient.isUnresolvedSelectorResidue(null));
    }

    @Test
    void messageEventAnswerResidueIsDropped() throws Exception {
        DifyStreamClient client = new DifyStreamClient("k", "http://localhost");
        Method extract = DifyStreamClient.class.getDeclaredMethod(
                "extractStreamAnswerText", JSONObject.class, String.class);
        extract.setAccessible(true);

        JSONObject residueEvent = new JSONObject();
        residueEvent.put("event", "message");
        residueEvent.put("answer", "1788001000007.json_text1776752651592.text");
        assertNull(extract.invoke(client, residueEvent, "message"));

        JSONObject normalEvent = new JSONObject();
        normalEvent.put("event", "message");
        normalEvent.put("answer", "{\"is_vulnerable\": \"不是漏洞！\"}");
        Object kept = extract.invoke(client, normalEvent, "message");
        assertTrue(String.valueOf(kept).contains("不是漏洞"));
    }
}
