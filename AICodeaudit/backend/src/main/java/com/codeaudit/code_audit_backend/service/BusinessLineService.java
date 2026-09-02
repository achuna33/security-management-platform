package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.BusinessLine;

import java.util.List;

public interface BusinessLineService {

    List<BusinessLine> getAll();

    BusinessLine getById(Long id);

    BusinessLine create(BusinessLine businessLine);

    BusinessLine update(Long id, BusinessLine businessLine);

    void delete(Long id);
}
