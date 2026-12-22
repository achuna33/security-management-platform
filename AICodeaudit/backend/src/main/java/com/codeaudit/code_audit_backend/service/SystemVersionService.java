package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.SystemVersionDTO;

public interface SystemVersionService {

    /** 构件的版本与构建时间；进程内不变，实现方只需解析一次。 */
    SystemVersionDTO resolve();
}
