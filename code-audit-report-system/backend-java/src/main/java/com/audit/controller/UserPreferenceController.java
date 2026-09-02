package com.audit.controller;

import com.audit.dto.UserPreferenceDto;
import com.audit.model.User;
import com.audit.service.UserPreferenceService;
import com.audit.util.SecurityUtils;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/user-preferences")
public class UserPreferenceController {

    @Autowired
    private UserPreferenceService userPreferenceService;

    @Autowired
    private ObjectMapper objectMapper;

    @GetMapping("/{key}")
    public ResponseEntity<UserPreferenceDto> getPreference(@PathVariable String key) {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(userPreferenceService.getPreference(user, key));
    }

    @PutMapping("/{key}")
    public ResponseEntity<UserPreferenceDto> savePreference(
            @PathVariable String key,
            @RequestBody Map<String, Object> body) {
        User user = SecurityUtils.getCurrentUser();
        Object raw = body == null ? null : body.get("value");
        String value;
        if (raw == null) {
            value = null;
        } else if (raw instanceof String) {
            value = (String) raw;
        } else {
            try {
                value = objectMapper.writeValueAsString(raw);
            } catch (JsonProcessingException e) {
                throw new IllegalArgumentException("偏好值无法序列化");
            }
        }
        return ResponseEntity.ok(userPreferenceService.savePreference(user, key, value));
    }
}
