package com.audit.controller;

import com.audit.dto.MailConfigDto;
import com.audit.model.User;
import com.audit.service.MailConfigService;
import com.audit.util.SecurityUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/system/mail-config")
@PreAuthorize("hasRole('SUPER_ADMIN')")
public class MailConfigController {

    @Autowired
    private MailConfigService mailConfigService;

    @GetMapping
    public ResponseEntity<MailConfigDto> getConfig() {
        return ResponseEntity.ok(mailConfigService.getConfig());
    }

    @PutMapping
    public ResponseEntity<MailConfigDto> saveConfig(@RequestBody MailConfigDto dto) {
        return ResponseEntity.ok(mailConfigService.saveConfig(dto));
    }

    @PostMapping("/test")
    public ResponseEntity<Void> sendTestEmail() {
        User user = SecurityUtils.getCurrentUser();
        mailConfigService.sendTestEmail(user);
        return ResponseEntity.ok().build();
    }
}
