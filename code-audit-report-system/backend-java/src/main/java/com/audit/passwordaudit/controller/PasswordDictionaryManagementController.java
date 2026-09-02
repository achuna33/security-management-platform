package com.audit.passwordaudit.controller;

import com.audit.passwordaudit.dto.PasswordAuditPageDto;
import com.audit.passwordaudit.dto.WeakPasswordDictionaryAddRequest;
import com.audit.passwordaudit.dto.WeakPasswordDictionaryAddResultDto;
import com.audit.passwordaudit.dto.WeakPasswordDictionaryEntryDto;
import com.audit.passwordaudit.dto.WeakPasswordDictionaryStatsDto;
import com.audit.passwordaudit.service.PasswordDictionaryManagementService;
import com.audit.util.ActionPermissions;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;

@RestController
@RequestMapping("/api/password-dictionary")
@PreAuthorize(ActionPermissions.CAN_MANAGE_PASSWORD_DICTIONARY)
public class PasswordDictionaryManagementController {

    @Autowired
    private PasswordDictionaryManagementService dictionaryManagementService;

    @GetMapping("/entries")
    public ResponseEntity<PasswordAuditPageDto<WeakPasswordDictionaryEntryDto>> list(
            @RequestParam(required = false) String keyword,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) throws Exception {
        return ResponseEntity.ok(dictionaryManagementService.listEntries(keyword, page, size));
    }

    @GetMapping("/stats")
    public ResponseEntity<WeakPasswordDictionaryStatsDto> stats() throws Exception {
        return ResponseEntity.ok(dictionaryManagementService.stats());
    }

    @GetMapping("/export")
    public ResponseEntity<byte[]> export(@RequestParam(required = false) String keyword) throws Exception {
        byte[] bytes = dictionaryManagementService.exportXlsx(keyword);
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.parseMediaType(
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"));
        headers.setContentDisposition(ContentDisposition.attachment()
                .filename("弱口令字典.xlsx", StandardCharsets.UTF_8)
                .build());
        return new ResponseEntity<>(bytes, headers, HttpStatus.OK);
    }

    @PostMapping("/entries")
    public ResponseEntity<WeakPasswordDictionaryAddResultDto> add(@RequestBody WeakPasswordDictionaryAddRequest request)
            throws Exception {
        return ResponseEntity.ok(dictionaryManagementService.addEntries(request == null ? null : request.getPasswords()));
    }
}
