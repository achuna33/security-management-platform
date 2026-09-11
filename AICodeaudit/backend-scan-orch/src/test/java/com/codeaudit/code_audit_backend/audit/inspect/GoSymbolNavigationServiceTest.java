package com.codeaudit.code_audit_backend.audit.inspect;

import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.GoSymbolAtResponse;
import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Go「跳转到定义」消歧：同文件声明短路 / 限定部不可跳 / 同目录 / 包名限定 /
 * 全局唯一 / 歧义 / 未命中 / Worker 不可达 / 图查询失败单独归因。
 */
class GoSymbolNavigationServiceTest {

    private GoDeepWorkerClient workerClient;
    private MethodRepository methodRepository;
    private GoSymbolNavigationService service;

    @BeforeEach
    void setUp() {
        workerClient = mock(GoDeepWorkerClient.class);
        methodRepository = mock(MethodRepository.class);
        service = new GoSymbolNavigationService(workerClient, methodRepository);
    }

    private static GoSymbolAtResponse symbol(String kind, String name, String base, int declLine) {
        GoSymbolAtResponse response = new GoSymbolAtResponse();
        response.setFound(true);
        response.setKind(kind);
        response.setName(name);
        response.setBase(base);
        response.setDeclLine(declLine);
        return response;
    }

    private static Method candidate(String file, int line, String receiver, String pkg) {
        Method method = new Method();
        method.setName("Decrypt");
        method.setFile(file);
        method.setStartLine(line);
        method.setReceiverType(receiver);
        method.setPackageName(pkg);
        method.setLanguage("go");
        return method;
    }

    @Test
    void sameFileDeclarationShortCircuitsWithoutGraphQuery() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("func-decl", "Unlock", null, 9));

        Map<String, Object> body = service.resolve(52L, "go_vuln/ctf/08/repository.go", "package repository", 20);

        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals(Boolean.TRUE, body.get("sameFile"));
        assertEquals("go_vuln/ctf/08/repository.go", body.get("entryName"));
        assertEquals(9, body.get("line"));
        verify(methodRepository, never()).findGoMethodCandidatesByName(anyLong(), anyString());
    }

    @Test
    void qualifierIsRejectedWithReadableReason() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("qualifier", "crypto", null, 0));

        Map<String, Object> body = service.resolve(52L, "a/b.go", "package a", 5);

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("not-navigable", body.get("reason"));
    }

    @Test
    void crossFileSameDirectoryWins() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("selector-sel", "Decrypt", "crypto", 0));
        List<Method> candidates = new ArrayList<Method>();
        candidates.add(candidate("go_vuln/pkg/crypto/crypto.go", 12, null, "go_vuln/pkg/crypto"));
        candidates.add(candidate("other/module/crypto.go", 3, null, "other/module/crypto"));
        when(methodRepository.findGoMethodCandidatesByName(eq(52L), eq("Decrypt"))).thenReturn(candidates);

        Map<String, Object> body = service.resolve(52L, "go_vuln/pkg/crypto/other.go", "package crypto", 8);

        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals("go_vuln/pkg/crypto/crypto.go", body.get("entryName"));
        assertEquals(12, body.get("line"));
        assertEquals(Boolean.FALSE, body.get("sameFile"));
    }

    @Test
    void baseQualifierMatchesPackageName() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("selector-sel", "Decrypt", "vault", 0));
        List<Method> candidates = new ArrayList<Method>();
        candidates.add(candidate("x/vault/a.go", 5, null, "x/vault"));
        candidates.add(candidate("y/other/b.go", 6, null, "y/other"));
        when(methodRepository.findGoMethodCandidatesByName(eq(52L), eq("Decrypt"))).thenReturn(candidates);

        Map<String, Object> body = service.resolve(52L, "main.go", "package main", 8);

        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals("x/vault/a.go", body.get("entryName"));
    }

    @Test
    void globallyUniqueCandidateWins() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("selector-sel", "Decrypt", null, 0));
        List<Method> candidates = new ArrayList<Method>();
        candidates.add(candidate("only/one.go", 7, "Vault", "only"));
        when(methodRepository.findGoMethodCandidatesByName(eq(52L), eq("Decrypt"))).thenReturn(candidates);

        Map<String, Object> body = service.resolve(52L, "main.go", "package main", 8);

        assertEquals(Boolean.TRUE, body.get("found"));
        assertEquals("only/one.go", body.get("entryName"));
        assertEquals("Vault", body.get("receiverType"));
    }

    @Test
    void ambiguousSymbolsReturnCandidates() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("selector-sel", "Decrypt", null, 0));
        List<Method> candidates = new ArrayList<Method>();
        candidates.add(candidate("a/v.go", 1, null, "a"));
        candidates.add(candidate("b/w.go", 2, null, "b"));
        candidates.add(candidate("c/x.go", 3, null, "c"));
        when(methodRepository.findGoMethodCandidatesByName(eq(52L), eq("Decrypt"))).thenReturn(candidates);

        Map<String, Object> body = service.resolve(52L, "main.go", "package main", 8);

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("ambiguous", body.get("reason"));
        assertEquals(3, ((List<?>) body.get("candidates")).size());
        assertNull(body.get("entryName"));
    }

    @Test
    void noGraphCandidatesReportsNotFound() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("ident", "http", null, 0));
        when(methodRepository.findGoMethodCandidatesByName(eq(52L), eq("http")))
                .thenReturn(new ArrayList<Method>());

        Map<String, Object> body = service.resolve(52L, "main.go", "package main", 8);

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("not-found", body.get("reason"));
        assertTrue(String.valueOf(body.get("message")).contains("GO_DEEP"));
    }

    @Test
    void workerFailureIsInBandNotException() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenThrow(new IllegalStateException("GO_DEEP Worker 未启用或 endpoint 为空"));

        Map<String, Object> body = service.resolve(52L, "main.go", "package main", 8);

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("worker-unavailable", body.get("reason"));
        verify(methodRepository, never()).findGoMethodCandidatesByName(anyLong(), anyString());
    }

    @Test
    void graphFailureHasDistinctReasonFromWorkerFailure() {
        when(workerClient.symbolAt(anyString(), anyString(), anyInt()))
                .thenReturn(symbol("selector-sel", "Decrypt", null, 0));
        when(methodRepository.findGoMethodCandidatesByName(anyLong(), anyString()))
                .thenThrow(new RuntimeException("Records with more than one value"));

        Map<String, Object> body = service.resolve(52L, "main.go", "package main", 8);

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("graph-error", body.get("reason"));
        assertFalse(String.valueOf(body.get("reason")).equals("worker-unavailable"));
    }

    @Test
    void symbolNotFoundFromWorkerIsInBand() {
        GoSymbolAtResponse miss = new GoSymbolAtResponse();
        miss.setFound(false);
        miss.setMessage("偏移处不是标识符");
        when(workerClient.symbolAt(anyString(), anyString(), anyInt())).thenReturn(miss);

        Map<String, Object> body = service.resolve(52L, "main.go", "package main", 8);

        assertEquals(Boolean.FALSE, body.get("found"));
        assertEquals("symbol-not-found", body.get("reason"));
        assertFalse(body.containsKey("line"));
    }
}
