package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.BusinessLine;
import com.codeaudit.code_audit_backend.service.BusinessLineService;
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
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorBody("业务线不存在，ID: " + id));
    }

    @PostMapping
    public ResponseEntity<?> create(@RequestBody BusinessLine businessLine) {
        try {
            BusinessLine created = businessLineService.create(businessLine);
            return ResponseEntity.status(HttpStatus.CREATED).body(created);
        } catch (IllegalArgumentException e) {
            HttpStatus status = isDuplicateNameError(e)
                    ? HttpStatus.CONFLICT
                    : HttpStatus.BAD_REQUEST;
            return ResponseEntity.status(status).body(errorBody(e.getMessage()));
        }
    }

    @PutMapping("/{id}")
    public ResponseEntity<?> update(@PathVariable Long id, @RequestBody BusinessLine businessLine) {
        try {
            BusinessLine updated = businessLineService.update(id, businessLine);
            return ResponseEntity.ok(updated);
        } catch (IllegalArgumentException e) {
            HttpStatus status = e.getMessage() != null && e.getMessage().contains("不存在")
                    ? HttpStatus.NOT_FOUND : HttpStatus.CONFLICT;
            return ResponseEntity.status(status).body(errorBody(e.getMessage()));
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
            return ResponseEntity.status(HttpStatus.CONFLICT).body(errorBody(e.getMessage()));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorBody(e.getMessage()));
        }
    }

    private boolean isDuplicateNameError(IllegalArgumentException e) {
        return e.getMessage() != null && e.getMessage().contains("已存在");
    }

    private Map<String, Object> errorBody(String message) {
        Map<String, Object> body = new HashMap<>();
        body.put("error", message);
        return body;
    }
}
