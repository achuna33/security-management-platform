package com.audit.controller;

import com.audit.service.LogService;
import com.audit.util.ActionPermissions;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/logs")
@PreAuthorize(ActionPermissions.CAN_VIEW_LOGS)
public class LogController {

    @Autowired
    private LogService logService;

    @GetMapping("/types")
    public ResponseEntity<?> getTypes() {
        return ResponseEntity.ok(logService.getSupportedTypes());
    }

    @GetMapping
    public ResponseEntity<?> getLogs(
            @RequestParam String type,
            @RequestParam(required = false) String date,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "100") String size) {
        try {
            boolean requestAll = "all".equalsIgnoreCase(size);
            int parsedSize = requestAll ? 0 : Integer.parseInt(size);
            LogService.LogPageResult result;
            if (requestAll) {
                result = logService.getRecentLogs(type, date, 0, true);
            } else if (page == 0) {
                result = logService.getRecentLogs(type, date, parsedSize, false);
            } else {
                result = logService.getLogs(type, date, page, parsedSize);
            }
            return ResponseEntity.ok(result);
        } catch (NumberFormatException e) {
            Map<String, String> err = new HashMap<>();
            err.put("message", "Invalid size, expected number or 'all'");
            return new ResponseEntity<>(err, HttpStatus.BAD_REQUEST);
        } catch (IllegalArgumentException e) {
            Map<String, String> err = new HashMap<>();
            err.put("message", e.getMessage());
            return new ResponseEntity<>(err, HttpStatus.BAD_REQUEST);
        } catch (IOException e) {
            Map<String, String> err = new HashMap<>();
            err.put("message", "Failed to read log file");
            return new ResponseEntity<>(err, HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
}
