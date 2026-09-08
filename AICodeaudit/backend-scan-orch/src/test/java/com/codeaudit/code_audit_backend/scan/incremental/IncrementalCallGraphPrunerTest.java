package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFilePayload;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class IncrementalCallGraphPrunerTest {

    @Mock
    private MethodRepository methodRepository;

    @Test
    void prunesOrphanMethodsNotInAccumulator() {
        Long projectId = 42L;
        Set<String> classes = Collections.singleton("com.foo.Bar");

        Map<String, Object> kept = new HashMap<String, Object>();
        kept.put("id", "42\u001fcom.foo.Bar.run()V");
        kept.put("className", "com.foo.Bar");
        CallGraphProjectAccumulator acc = new CallGraphProjectAccumulator();
        acc.merge(new CallGraphFilePayload("Bar.java", "com.foo.Bar",
                Collections.singletonList(kept), Collections.<Map<String, Object>>emptyList()));

        when(methodRepository.findMethodIdsByClassName(projectId, "com.foo.Bar"))
                .thenReturn(Arrays.asList(
                        "42\u001fcom.foo.Bar.run()V",
                        "42\u001fcom.foo.Bar.oldHelper()V"));

        int pruned = IncrementalCallGraphPruner.pruneStaleMethods(
                projectId, classes, acc, methodRepository);

        assertEquals(1, pruned);
        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<String>> captor = ArgumentCaptor.forClass(List.class);
        verify(methodRepository).deleteMethodsByIds(eq(projectId), captor.capture());
        assertEquals(Collections.singletonList("42\u001fcom.foo.Bar.oldHelper()V"), captor.getValue());
    }

    @Test
    void keepsInnerClassMethods() {
        Long projectId = 7L;
        Set<String> classes = new HashSet<String>(Collections.singletonList("com.foo.Bar"));

        Map<String, Object> inner = new HashMap<String, Object>();
        inner.put("id", "7\u001fcom.foo.Bar$Inner.work()V");
        inner.put("className", "com.foo.Bar$Inner");
        CallGraphProjectAccumulator acc = new CallGraphProjectAccumulator();
        acc.merge(new CallGraphFilePayload("Bar.java", "com.foo.Bar",
                Collections.singletonList(inner), Collections.<Map<String, Object>>emptyList()));

        when(methodRepository.findMethodIdsByClassName(projectId, "com.foo.Bar"))
                .thenReturn(Collections.singletonList("7\u001fcom.foo.Bar$Inner.work()V"));

        int pruned = IncrementalCallGraphPruner.pruneStaleMethods(
                projectId, classes, acc, methodRepository);

        assertEquals(0, pruned);
    }
}
