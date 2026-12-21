package com.audit.integration.sast;

import com.audit.integration.sast.dto.SastSystemPushRequest;
import com.audit.integration.sast.dto.SastSystemPushResponse;
import com.audit.integration.sast.dto.SastSystemPushResult;
import com.audit.model.System;
import com.audit.repository.SystemRepository;
import com.audit.service.SastIntegrationConfigService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

import java.util.List;

@Service
public class SastOutboundSystemPushService {

    private static final String TOKEN_HEADER = "X-Integration-Token";

    @Autowired
    private SystemRepository systemRepository;

    @Autowired
    private SastIntegrationConfigService configService;

    private final RestTemplate restTemplate = new RestTemplate();

    public SastSystemPushResult pushSystems(SastSystemPushMode mode) {
        SastSystemPushMode effectiveMode = mode == null ? SastSystemPushMode.INCREMENTAL : mode;
        SastIntegrationConfigService.EffectiveConfig config = configService.getEffectiveConfig();
        validateConfig(config);

        List<System> systems = systemRepository.findAll();
        SastSystemPushResult result = new SastSystemPushResult();
        result.setMode(effectiveMode.getValue());
        result.setTotal(systems.size());

        String endpoint = buildEndpoint(config.getApiBaseUrl());
        for (System system : systems) {
            if (effectiveMode == SastSystemPushMode.INCREMENTAL && system.getSastSystemId() != null) {
                result.setSkipped(result.getSkipped() + 1);
                continue;
            }
            pushOne(system, effectiveMode, endpoint, config.getSyncToken(), result);
        }
        return result;
    }

    private void pushOne(System system,
                         SastSystemPushMode mode,
                         String endpoint,
                         String token,
                         SastSystemPushResult result) {
        try {
            SastSystemPushResponse response = doPush(system, mode, endpoint, token);
            result.setPushed(result.getPushed() + 1);
            if (response != null && response.isCreated()) {
                result.setCreated(result.getCreated() + 1);
            } else if (response != null && response.isUpdated()) {
                result.setUpdated(result.getUpdated() + 1);
            }
            if (response != null && response.getSastSystemId() != null) {
                system.setSastSystemId(response.getSastSystemId());
                systemRepository.save(system);
            }
        } catch (Exception ex) {
            String name = system.getSystemName() != null ? system.getSystemName() : String.valueOf(system.getId());
            result.addError(name + ": " + ex.getMessage());
        }
    }

    private SastSystemPushResponse doPush(System system,
                                          SastSystemPushMode mode,
                                          String endpoint,
                                          String token) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.set(TOKEN_HEADER, token);

        ResponseEntity<SastSystemPushResponse> response = restTemplate.exchange(
                endpoint,
                HttpMethod.POST,
                new HttpEntity<SastSystemPushRequest>(toRequest(system, mode), headers),
                SastSystemPushResponse.class);
        if (!response.getStatusCode().is2xxSuccessful()) {
            throw new RestClientException("随影·代码审计系统返回状态 " + response.getStatusCodeValue());
        }
        return response.getBody();
    }

    private SastSystemPushRequest toRequest(System system, SastSystemPushMode mode) {
        SastSystemPushRequest request = new SastSystemPushRequest();
        request.setVulnOpsSystemId(system.getId());
        request.setSastSystemId(system.getSastSystemId());
        request.setSystemName(system.getSystemName());
        request.setSystemShortName(system.getSystemAbbreviation());
        request.setSystemAbbreviation(system.getSystemAbbreviation());
        request.setBusinessLineName(system.getBusinessLine());
        request.setBusinessLine(system.getBusinessLine());
        request.setSystemOwner(system.getSystemOwner());
        request.setRepositoryUrl(system.getRepositoryUrl());
        request.setTestInfo(system.getTestInfo());
        request.setInternetFacing(Boolean.TRUE.equals(system.getInternetFacing()));
        request.setMode(mode.getValue());
        return request;
    }

    private void validateConfig(SastIntegrationConfigService.EffectiveConfig config) {
        if (config == null || !config.isEnabled()) {
            throw new IllegalStateException("代码审计集成未启用");
        }
        if (!StringUtils.hasText(config.getApiBaseUrl())) {
            throw new IllegalStateException("未配置随影·代码审计系统 API 地址");
        }
        if (!StringUtils.hasText(config.getSyncToken())) {
            throw new IllegalStateException("未配置 X-Integration-Token");
        }
    }

    private String buildEndpoint(String apiBaseUrl) {
        String base = apiBaseUrl.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        if (base.endsWith("/api")) {
            return base + "/integrations/vuln-ops/systems/upsert";
        }
        return base + "/api/integrations/vuln-ops/systems/upsert";
    }
}
