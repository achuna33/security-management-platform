package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.BusinessLine;
import com.codeaudit.code_audit_backend.service.BusinessLineService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/business-lines")
public class BusinessLineController {

    @Autowired
    private BusinessLineService businessLineService;

    @GetMapping
    public ResponseEntity<List<BusinessLine>> getAll() {
        return ResponseEntity.ok(businessLineService.getAll());
    }

    @GetMapping("/{id}")
    public ResponseEntity<?> getById(@PathVariable Long id) {
        BusinessLine line = businessLineService.getById(id);
        if (line != null) {
            return ResponseEntity.ok(line);
        }
        return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, "业务线不存在，ID: " + id, null));
    }

    @PostMapping
    public ResponseEntity<?> create(@RequestBody BusinessLine businessLine) {
        try {
            BusinessLine created = businessLineService.create(businessLine);
            return ResponseEntity.status(HttpStatus.CREATED).body(created);
        } catch (IllegalArgumentException e) {
            ErrorCode code = isDuplicateNameError(e) ? ErrorCode.CONFLICT : ErrorCode.BAD_REQUEST;
            return ResponseEntity.status(code.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(code, e.getMessage(), null));
        }
    }

    @PutMapping("/{id}")
    public ResponseEntity<?> update(@PathVariable Long id, @RequestBody BusinessLine businessLine) {
        try {
            BusinessLine updated = businessLineService.update(id, businessLine);
            return ResponseEntity.ok(updated);
        } catch (IllegalArgumentException e) {
            ErrorCode code = e.getMessage() != null && e.getMessage().contains("不存在")
                    ? ErrorCode.NOT_FOUND : ErrorCode.CONFLICT;
            return ResponseEntity.status(code.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(code, e.getMessage(), null));
        }
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<?> delete(@PathVariable Long id) {
        try {
            businessLineService.delete(id);
            Map<String, Object> body = new HashMap<>();
            body.put("message", "删除成功");
            return ResponseEntity.ok(body);
        } catch (IllegalStateException e) {
            return ResponseEntity.status(ErrorCode.CONFLICT.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.CONFLICT, e.getMessage(), null));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        }
    }

    private boolean isDuplicateNameError(IllegalArgumentException e) {
        return e.getMessage() != null && e.getMessage().contains("已存在");
    }
}
