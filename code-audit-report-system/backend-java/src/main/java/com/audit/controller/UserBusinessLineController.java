package com.audit.controller;

import com.audit.dto.UserBusinessLineDto;
import com.audit.model.User;
import com.audit.service.BusinessLineAccessService;
import com.audit.service.UserBusinessLineService;
import com.audit.service.UserService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/users")
public class UserBusinessLineController {

    @Autowired
    private UserBusinessLineService userBusinessLineService;

    @Autowired
    private UserService userService;

    @Autowired
    private BusinessLineAccessService businessLineAccessService;

    /** 从技术系统全表汇总，供超级管理员分配用户业务线 */
    @GetMapping("/business-lines/distinct")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<List<String>> getDistinctBusinessLines() {
        return ResponseEntity.ok(businessLineAccessService.getDistinctBusinessLines());
    }

    @GetMapping("/{userId}/business-lines")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<UserBusinessLineDto> getUserBusinessLines(@PathVariable Long userId) {
        User user = userService.getUserById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + userId));

        UserBusinessLineDto dto = new UserBusinessLineDto();
        dto.setBusinessLines(userBusinessLineService.getBusinessLinesForUser(userId));
        dto.setEffectiveBusinessLines(businessLineAccessService.getEffectiveBusinessLinesList(user));
        return ResponseEntity.ok(dto);
    }

    @PutMapping("/{userId}/business-lines")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<UserBusinessLineDto> replaceUserBusinessLines(
            @PathVariable Long userId,
            @RequestBody UserBusinessLineDto body) {
        User user = userService.getUserById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + userId));

        List<String> saved = userBusinessLineService.replaceUserBusinessLines(
                userId, body.getBusinessLines());

        UserBusinessLineDto dto = new UserBusinessLineDto();
        dto.setBusinessLines(saved);
        dto.setEffectiveBusinessLines(businessLineAccessService.getEffectiveBusinessLinesList(user));
        return ResponseEntity.ok(dto);
    }
}
