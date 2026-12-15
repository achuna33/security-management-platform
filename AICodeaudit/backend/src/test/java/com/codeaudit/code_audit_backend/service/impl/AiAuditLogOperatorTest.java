package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.repository.AiAuditLogRepository;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * AI 审计事件的写入是异步的，异步线程上没有登录态：没带操作人的记录必须在调用线程上把操作人取好，
 * 不能留到异步线程上解析（那样一律成了 anonymous）。
 */
@ExtendWith(MockitoExtension.class)
class AiAuditLogOperatorTest {

    @Mock
    private AiAuditLogRepository repository;
    @Mock
    private AiAuditLogWriter writer;

    private AiAuditLogServiceImpl service;

    @BeforeEach
    void setUp() {
        service = new AiAuditLogServiceImpl(repository, writer);
    }

    @Test
    void operatorIsResolvedOnTheCallingThread() {
        AiAuditLogRecord record = recordWithoutOperator();

        LogUtils.runAs("alice", () -> service.record(record));

        ArgumentCaptor<String> operator = ArgumentCaptor.forClass(String.class);
        verify(writer).write(same(record), operator.capture(), any());
        assertEquals("alice", operator.getValue());
    }

    @Test
    void operatorGivenByTheCallerIsKept() {
        AiAuditLogRecord record = recordWithoutOperator().operator("bob");

        LogUtils.runAs("alice", () -> service.record(record));

        verify(writer).write(same(record), eq("bob"), any());
    }

    @Test
    void withoutAnyoneActingTheOperatorStaysAnonymous() {
        AiAuditLogRecord record = recordWithoutOperator();

        service.record(record);

        verify(writer).write(same(record), eq("anonymous"), any());
    }

    @Test
    void nothingIsWrittenForABlankEvent() {
        service.record(null);
        service.record(AiAuditLogRecord.of("  ", "success"));

        verify(writer, never()).write(any(), anyString(), any());
    }

    private static AiAuditLogRecord recordWithoutOperator() {
        return AiAuditLogRecord.of("DEFECT_AUDIT_COMPLETE", "success").projectId(7L).defectId(9L);
    }
}
