package com.codeaudit.code_audit_backend.scan.inventory;

import org.junit.jupiter.api.Test;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class FactsRouteEntryNormalizerTest {
    @Test
    void expandsOnlyExplicitMethodAndPathArraysAndKeepsMountScope() {
        Map<String, Object> route = row("handler", "load", "methods", Arrays.asList("GET", "HEAD"),
                "paths", Arrays.asList("/Orders", "/orders/"), "mountChain",
                Collections.singletonList(row("prefix", "/api")), "controlBindings",
                Collections.singletonList(row("status", "COVERED", "origin", "routes.ts:1")));
        List<EntryRecord> entries = FactsRouteEntryNormalizer.normalize(Collections.singletonList(route), "node", null);
        assertEquals(4, entries.size());
        assertEquals("/Orders", entries.get(0).getRoute());
        assertEquals("/orders/", entries.get(1).getRoute());
        assertEquals("HEAD", entries.get(2).getHttpMethod());
        assertEquals("/api", entries.get(0).getMountChain().get(0).get("prefix"));
        assertEquals("UNKNOWN", entries.get(0).getControlBindings().get(0).get("status"));
    }
    @Test
    void resolvesHandlerToRealNodeLocationWithoutMergingAliases() {
        Map<String, Object> route = row("handlerLogicalId", "js:src/orders.ts#load", "method", "get", "path", "/orders/:id");
        Map<String, Object> alias = row("handlerLogicalId", "js:src/orders.ts#load", "method", "post", "path", "/public/orders/:id");
        Map<String, Object> node = row("logicalId", "js:src/orders.ts#load", "file", "src/orders.ts", "name", "load", "line", 42);
        List<EntryRecord> records = FactsRouteEntryNormalizer.normalize(Arrays.asList(route, alias),
                Collections.singletonList(node), "NODE_SAST", null);
        assertEquals(2, records.size());
        assertEquals("src/orders.ts", records.get(0).getFilePath());
        assertEquals(42, records.get(0).getLine());
        assertEquals("load", records.get(0).getMethodName());
        assertEquals("node", records.get(0).getFramework());
        assertNotEquals(records.get(0).getRoute(), records.get(1).getRoute());
        assertEquals("POST", records.get(1).getHttpMethod());
    }

    @Test
    void unresolvedLocationNeverMasqueradesAsHandlerIdAndTwoPartSignatureKeepsMethodName() {
        Map<String, Object> route = row("handlerLogicalId", "python:app/orders.py#OrderView.load", "method", "get", "path", "/orders");
        EntryRecord record = FactsRouteEntryNormalizer.normalize(Collections.singletonList(route), "PYTHON_SAST", null).get(0);
        assertNull(record.getFilePath());
        assertEquals(0, record.getLine());
        assertEquals("OrderView.load", record.getMethodName());
        assertEquals("python", record.getFramework());
    }

    @Test
    void pythonDeclarationDiscoveryHasNoHttpTransportAndRetainsItsSourceIdentity() {
        Map<String, Object> route = row("handlerLogicalId", "python:orders.py#read", "method", "GET", "path", "/invented",
                "discoveryKind", "PYTHON_HANDLER_DECLARATION", "sourceDeclarationRouteId", "declared-route",
                "mountChain", Collections.singletonList(row("kind", "PYTHON_ASSEMBLY_ENTRY", "binding", row("kind", "HANDLER_DECLARATION"))));
        Map<String, Object> node = row("logicalId", "python:orders.py#read", "file", "orders.py", "name", "read", "line", 5);
        EntryRecord record = FactsRouteEntryNormalizer.normalize(Collections.singletonList(route), Collections.singletonList(node), "PYTHON_SAST", null).get(0);
        assertEquals(EntryRecord.EntryKind.CONFIG_DECLARED, record.getEntryKind()); assertNull(record.getHttpMethod()); assertNull(record.getRoute());
        EntryVariant variant = EntryVariant.from(1L, record);
        assertEquals("declared-route", variant.getTransportBinding().get("sourceDeclarationRouteId"));
        assertEquals("PYTHON_HANDLER_DECLARATION", variant.getTransportBinding().get("discoveryKind"));
        assertNull(variant.getTransportBinding().get("httpMethod")); assertNull(variant.getTransportBinding().get("route"));
    }

    @Test
    void pythonSamePathAndHandlerOnDifferentApplicationContextsHaveDistinctEntryKeys() {
        Map<String, Object> first = row("handlerLogicalId", "python:orders.py#read", "method", "GET", "path", "/orders",
                "discoveryKind", "PYTHON_MOUNT_CANDIDATE", "sourceDeclarationRouteId", "first",
                "mountChain", Collections.singletonList(row("kind", "PYTHON_ASSEMBLY_ENTRY", "binding", row("application", "first"))));
        Map<String, Object> second = new LinkedHashMap<String, Object>(first);
        second.put("sourceDeclarationRouteId", "second"); second.put("mountChain", Collections.singletonList(row("kind", "PYTHON_ASSEMBLY_ENTRY", "binding", row("application", "second"))));
        Map<String, Object> node = row("logicalId", "python:orders.py#read", "file", "orders.py", "name", "read", "line", 5);
        List<EntryRecord> records = FactsRouteEntryNormalizer.normalize(Arrays.asList(first, second), Collections.singletonList(node), "PYTHON_SAST", null);
        assertEquals(2, records.size());
        assertNotEquals(EntryVariant.from(1L, records.get(0)).getEntryKey(), EntryVariant.from(1L, records.get(1)).getEntryKey());
        assertEquals(EntryRecord.EntryKind.ANNOTATION_ROUTE, records.get(0).getEntryKind());
    }

    private Map<String, Object> row(Object... fields) {
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        for (int index = 0; index < fields.length; index += 2) {
            row.put(String.valueOf(fields[index]), fields[index + 1]);
        }
        return row;
    }
}
