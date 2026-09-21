package com.codeaudit.scanorch.log;

import com.codeaudit.common.log.FileLogTailReader;
import com.codeaudit.common.log.LogTail;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDate;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

@RestController
@RequestMapping("/internal/logs")
public class InternalLogController {

    private static final Set<Integer> ALLOWED_LINES = new HashSet<Integer>(Arrays.asList(100, 500, 1000, 5000));

    private final ScanOrchLogService scanOrchLogService;

    public InternalLogController(ScanOrchLogService scanOrchLogService) {
        this.scanOrchLogService = scanOrchLogService;
    }

    @GetMapping
    public ResponseEntity<Map<String, Object>> getLogs(
            @RequestParam String type,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate date,
            @RequestParam(defaultValue = "500") int lines) {
        if (!ALLOWED_LINES.contains(lines)) {
            return ResponseEntity.badRequest().body(errorBody("lines 仅支持: 100、500、1000、5000"));
        }
        LocalDate d = date != null ? date : LocalDate.now();
        LogTail tail = scanOrchLogService.readTail(type, d, lines);
        if (tail.isError()) {
            HttpStatus status = FileLogTailReader.UNSUPPORTED_TYPE.equals(tail.getMessage())
                    ? HttpStatus.BAD_REQUEST
                    : HttpStatus.INTERNAL_SERVER_ERROR;
            return ResponseEntity.status(status).body(errorBody(tail.getMessage()));
        }
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("content", tail.getContent());
        body.put("resolvedFiles", tail.getResolvedFiles());
        body.put("source", FileLogTailReader.SOURCE_SCAN_ORCH);
        return ResponseEntity.ok(body);
    }

    private static Map<String, Object> errorBody(String message) {
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("content", "");
        body.put("resolvedFiles", java.util.Collections.emptyList());
        body.put("message", message);
        body.put("source", FileLogTailReader.SOURCE_SCAN_ORCH);
        return body;
    }
}
