package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.SystemLogViewDTO;

import java.time.LocalDate;

public interface SystemLogService {

    SystemLogViewDTO readTail(String type, LocalDate date, int maxLines);
}
