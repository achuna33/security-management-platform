package com.audit.integration.sast;

import com.audit.exception.ApiErrorCode;
import com.audit.exception.ApiErrorResponse;
import com.audit.integration.sast.dto.SastSystemListItemDto;
import com.audit.integration.sast.dto.SastSystemUpsertRequestDto;
import com.audit.integration.sast.dto.SastSystemUpsertResponseDto;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/integrations/sast")
@PreAuthorize("hasRole('INTEGRATION_SAST')")
public class SastIntegrationController {

    private static final Logger logger = LoggerFactory.getLogger(SastIntegrationController.class);

    @Autowired
    private SastSystemSyncService sastSystemSyncService;

    @Autowired
    private SastVulnerabilitySyncService sastVulnerabilitySyncService;

    @GetMapping("/systems")
    public ResponseEntity<List<SastSystemListItemDto>> listSystems() {
        return ResponseEntity.ok(sastSystemSyncService.listAllForMatching());
    }

    @GetMapping("/systems/by-sast-id/{sastSystemId}")
    public ResponseEntity<?> getBySastSystemId(@PathVariable Long sastSystemId) {
        return sastSystemSyncService.findBySastSystemId(sastSystemId)
                .<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElse(ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(ApiErrorResponse.of(ApiErrorCode.NOT_FOUND, "SAST system not found: " + sastSystemId)));
    }

    @PostMapping("/systems/upsert")
    public ResponseEntity<?> upsert(@RequestBody SastSystemUpsertRequestDto request) {
        try {
            SastSystemUpsertResponseDto result = sastSystemSyncService.upsert(request);
            HttpStatus status = result.isCreated() ? HttpStatus.CREATED : HttpStatus.OK;
            return new ResponseEntity<>(result, status);
        } catch (IllegalArgumentException e) {
            logger.warn("SAST system upsert rejected: {}", e.getMessage());
            return ResponseEntity.badRequest()
                    .body(ApiErrorResponse.of(ApiErrorCode.VALIDATION_FAILED, e.getMessage()));
        }
    }

    @PostMapping("/vulnerabilities/upsert-batch")
    public ResponseEntity<?> upsertVulnerabilities(@RequestBody com.audit.integration.sast.dto.SastVulnerabilityBatchUpsertRequestDto request) {
        try {
            return ResponseEntity.ok(sastVulnerabilitySyncService.upsertBatch(request));
        } catch (IllegalArgumentException e) {
            logger.warn("SAST vulnerability batch upsert rejected: {}", e.getMessage());
            return ResponseEntity.badRequest()
                    .body(ApiErrorResponse.of(ApiErrorCode.VALIDATION_FAILED, e.getMessage()));
        }
    }
}
