package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.SystemLogViewDTO;
import com.codeaudit.common.log.FileLogTailReader;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpStatusCodeException;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

import java.time.LocalDate;

/**
 * 从独立 scan-orchestrator 拉取日志尾部。令牌只走请求头，不入日志。
 */
@Component
public class ScanOrchLogClient {

    public static final String UNREACHABLE_PREFIX = "扫描编排日志不可达";

    private final RestTemplate restTemplate;
    private final ObjectMapper objectMapper;

    @Value("${scan.orch.base-url:}")
    private String baseUrl;

    @Value("${scan.orch.internal-token:}")
    private String internalToken;

    @Autowired
    public ScanOrchLogClient(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(2000);
        factory.setReadTimeout(10000);
        this.restTemplate = new RestTemplate(factory);
    }

    ScanOrchLogClient(ObjectMapper objectMapper, RestTemplate restTemplate) {
        this.objectMapper = objectMapper;
        this.restTemplate = restTemplate;
    }

    public boolean isConfigured() {
        return baseUrl != null && !baseUrl.trim().isEmpty();
    }

    public SystemLogViewDTO fetch(String type, LocalDate date, int maxLines) {
        String root = baseUrl.trim();
        while (root.endsWith("/")) {
            root = root.substring(0, root.length() - 1);
        }
        String uri = UriComponentsBuilder.fromHttpUrl(root + "/internal/logs")
                .queryParam("type", type)
                .queryParam("date", date.toString())
                .queryParam("lines", maxLines)
                .build(true)
                .toUriString();
        HttpHeaders headers = new HttpHeaders();
        headers.set("X-Internal-Token", internalToken == null ? "" : internalToken);
        try {
            ResponseEntity<SystemLogViewDTO> resp = restTemplate.exchange(
                    uri, HttpMethod.GET, new HttpEntity<Void>(headers), SystemLogViewDTO.class);
            SystemLogViewDTO body = resp.getBody();
            if (body == null) {
                return unreachable("空响应");
            }
            if (body.getSource() == null || body.getSource().trim().isEmpty()) {
                body.setSource(FileLogTailReader.SOURCE_SCAN_ORCH);
            }
            return body;
        } catch (HttpStatusCodeException e) {
            SystemLogViewDTO parsed = tryParse(e.getResponseBodyAsString());
            if (parsed != null && parsed.getMessage() != null) {
                if (e.getStatusCode().is4xxClientError()
                        && FileLogTailReader.UNSUPPORTED_TYPE.equals(parsed.getMessage())) {
                    return parsed;
                }
                return unreachable(statusLabel(e.getRawStatusCode()));
            }
            return unreachable(statusLabel(e.getRawStatusCode()));
        } catch (RestClientException e) {
            return unreachable("连接失败");
        }
    }

    private SystemLogViewDTO tryParse(String json) {
        if (json == null || json.isEmpty()) {
            return null;
        }
        try {
            return objectMapper.readValue(json, SystemLogViewDTO.class);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String statusLabel(int status) {
        if (status == 401 || status == 403) {
            return "内部鉴权失败";
        }
        return "HTTP " + status;
    }

    private static SystemLogViewDTO unreachable(String detail) {
        return SystemLogViewDTO.error(UNREACHABLE_PREFIX + ": " + detail);
    }
}
