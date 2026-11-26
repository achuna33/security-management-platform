package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.PocRouteConsistency.RouteFact;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

/**
 * 链路入口锚解析器单测（AVUL-SAST-00022004 复发形态整改 W1/W2 事实源）：
 * 类锚/文件锚命中取链首方向第一个命中节点；事实不可得（服务缺席/开关关/清单空）与
 * 无命中（截断链）一律返回 null，由调用方回落旧口径或不组化——诚实面：无事实不裁决。
 */
@ExtendWith(MockitoExtension.class)
class ChainEntryAnchorResolverTest {

    @Mock
    private EntryRouteFactsService factsService;

    @Test
    void resolvesFirstInventoryHitFromChainHead() {
        ChainEntryAnchorResolver resolver = resolver(true);
        when(factsService.hasEntries(7L)).thenReturn(true);
        when(factsService.entryRouteFactsFor(eq(7L), anyList(), anyList()))
                .thenReturn(Collections.<RouteFact>emptyList(),
                        Collections.<RouteFact>emptyList(),
                        Collections.singletonList(routeFact()));

        String anchor = resolver.entryAnchorOf(7L, Arrays.asList(
                node("com.acme.mall.service.FileStorageService", "save", "com.acme.mall.service.FileStorageService.save(...)V"),
                node("com.acme.mall.service.FileHelper", "normalize", "com.acme.mall.service.FileHelper.normalize(...)V"),
                node("com.acme.mall.resource.FileController", "avatar", "com.acme.mall.resource.FileController.avatar(...)V"),
                node("java.nio.file.Files", "write", "java.nio.file.Files.write(...)V")));

        // 前两个节点未命中，链上第一个命中入口清单的节点是 FileController.avatar
        assertEquals("com.acme.mall.resource.FileController.avatar(...)V", anchor);
    }

    @Test
    void methodAnchorMatchesControllerEntryBeforeSink() {
        ChainEntryAnchorResolver resolver = resolver(true);
        when(factsService.hasEntries(7L)).thenReturn(true);
        when(factsService.entryRouteFactsFor(eq(7L), anyList(), anyList()))
                .thenReturn(Collections.singletonList(routeFact()));

        // 全链第一跳就是入口（全链形态）：锚 = 链首节点（与旧链首口径同值，组键不变）
        assertEquals("com.acme.mall.resource.FileController.avatar(...)V",
                resolver.entryAnchorOf(7L, Collections.singletonList(
                        node("com.acme.mall.resource.FileController", "avatar",
                                "com.acme.mall.resource.FileController.avatar(...)V"))));
    }

    @Test
    void truncatedChainWithoutInventoryHitReturnsNull() {
        ChainEntryAnchorResolver resolver = resolver(true);
        when(factsService.hasEntries(7L)).thenReturn(true);
        when(factsService.entryRouteFactsFor(eq(7L), anyList(), anyList()))
                .thenReturn(Collections.<RouteFact>emptyList());

        // 截断链（save → write，无 Controller 节点）：清单可得但无命中 → null（调用方不组化）
        assertNull(resolver.entryAnchorOf(7L, Arrays.asList(
                node("com.acme.mall.resource.FileStorageService", "save",
                        "com.acme.mall.resource.FileStorageService.save(...)V"),
                node("java.nio.file.Files", "write", "java.nio.file.Files.write(...)V"))));
    }

    @Test
    void factsUnavailableWhenServiceAbsentOrDisabled() {
        ChainEntryAnchorResolver absent = new ChainEntryAnchorResolver();
        absent.enabled = true;
        assertNull(absent.entryAnchorOf(7L, Collections.singletonList(
                node("com.acme.mall.resource.FileController", "avatar",
                        "com.acme.mall.resource.FileController.avatar(...)V"))));
        assertFalse(absent.entryFactsAvailable(7L));

        ChainEntryAnchorResolver disabled = resolver(false);
        assertFalse(disabled.entryFactsAvailable(7L));
        // 开关关：不查清单、直接回落旧口径（返回 null 由调用方回落链首）
        assertNull(disabled.entryAnchorOf(7L, Collections.singletonList(
                node("com.acme.mall.resource.FileController", "avatar",
                        "com.acme.mall.resource.FileController.avatar(...)V"))));
    }

    @Test
    void factsUnavailableWhenInventoryEmpty() {
        ChainEntryAnchorResolver resolver = resolver(true);
        when(factsService.hasEntries(7L)).thenReturn(false);

        assertFalse(resolver.entryFactsAvailable(7L));
        assertNull(resolver.entryAnchorOf(7L, Collections.singletonList(
                node("com.acme.mall.resource.FileController", "avatar",
                        "com.acme.mall.resource.FileController.avatar(...)V"))));
    }

    @Test
    void nullProjectOrEmptyChainIsUnavailable() {
        ChainEntryAnchorResolver resolver = resolver(true);
        when(factsService.hasEntries(7L)).thenReturn(true);

        assertFalse(resolver.entryFactsAvailable(null));
        assertNull(resolver.entryAnchorOf(7L, Collections.<CallChainNode>emptyList()));
        assertNull(resolver.entryAnchorOf(7L, null));
    }

    // ---- fixtures ----

    private ChainEntryAnchorResolver resolver(boolean enabled) {
        ChainEntryAnchorResolver resolver = new ChainEntryAnchorResolver();
        resolver.enabled = enabled;
        resolver.entryRouteFactsService = factsService;
        return resolver;
    }

    private static RouteFact routeFact() {
        return new RouteFact("POST", "/api/resource/file/avatar",
                "src/main/java/com/acme/resource/FileController.java", "avatar");
    }

    private static CallChainNode node(String className, String methodName, String logicalSignature) {
        return CallChainNode.builder()
                .className(className)
                .methodName(methodName)
                .logicalSignature(logicalSignature)
                .file("src/main/java/" + className.replace('.', '/') + ".java")
                .build();
    }
}
