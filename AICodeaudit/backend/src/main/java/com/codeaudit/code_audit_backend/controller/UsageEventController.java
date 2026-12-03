package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.UsageEventRequest;
import com.codeaudit.code_audit_backend.model.UsageEvent;
import com.codeaudit.code_audit_backend.repository.UsageEventRepository;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.regex.Pattern;

/**
 * 最小埋点（结果体验 v2 TODO-240，设计稿 §6.4）：登录即可上报（无 @PreAuthorize；匿名请求由安全配置拦截）。
 * 服务端只做格式校验与截断——type 必须匹配 {@code ^[a-z][a-z0-9_]{0,63}$}；props 序列化超过 4096 字符
 * 整体丢弃（只留类型）。写入失败只记 warn 日志，不向客户端报错（恒返回 204）——埋点永不影响主流程。
 */
@Slf4j
@RestController
@RequestMapping("/api/usage-events")
@RequiredArgsConstructor
public class UsageEventController {

    /** 事件类型格式：小写字母开头，只含小写字母 / 数字 / 下划线，最长 64。 */
    static final Pattern TYPE_PATTERN = Pattern.compile("^[a-z][a-z0-9_]{0,63}$");
    /** props 序列化后的字符数上限；超限整体丢弃——埋点不承载大内容。 */
    static final int MAX_PROPS_CHARS = 4096;

    private final UsageEventRepository usageEventRepository;

    @PostMapping
    public ResponseEntity<Map<String, Object>> report(@RequestBody(required = false) UsageEventRequest request) {
        if (request == null || request.getType() == null || !TYPE_PATTERN.matcher(request.getType().trim()).matches()) {
            return ResponseEntity.badRequest().build();
        }
        try {
            UsageEvent event = new UsageEvent();
            event.setEventType(request.getType().trim());
            event.setProjectId(request.getProjectId());
            event.setTaskId(request.getTaskId());
            event.setFindingId(request.getFindingId());
            event.setUsername(LogUtils.resolveUsername());
            String propsJson = serializeProps(request.getProps());
            if (propsJson != null && propsJson.length() > MAX_PROPS_CHARS) {
                // 超限整体丢弃：埋点只记「发生过什么动作」，不承载大内容
                propsJson = null;
            }
            event.setPropsJson(propsJson);
            usageEventRepository.save(event);
        } catch (Exception ex) {
            log.warn("埋点事件写入失败（不影响请求）: {}", ex.getMessage());
        }
        return ResponseEntity.noContent().build();
    }

    private String serializeProps(Map<String, Object> props) {
        if (props == null || props.isEmpty()) {
            return null;
        }
        try {
            return new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(props);
        } catch (Exception ex) {
            return null;
        }
    }
}
