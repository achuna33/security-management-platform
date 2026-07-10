package com.audit.service;

import com.audit.dto.CodingConfigDto;
import com.audit.util.HTTPClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

@Service
public class CodingTokenService {
    private static final Logger logger = LoggerFactory.getLogger(CodingTokenService.class);

    @Value("${CodingAddr}")
    private String codingAddr;

    private final CodingConfigService codingConfigService;
    private final HTTPClient httpClient = new HTTPClient();

    public CodingTokenService(CodingConfigService codingConfigService) {
        this.codingConfigService = codingConfigService;
    }

    /**
     * Obtain a Coding session token using credentials stored in coding_config.
     */
    public String getCodingToken() {
        CodingConfigDto config = codingConfigService.getCurrentConfig();
        if (!StringUtils.hasText(config.getUsername()) || !StringUtils.hasText(config.getPassword())) {
            throw new IllegalStateException("Coding credentials are not configured. Set them in Coding settings first.");
        }

        String baseUrl = codingAddr.endsWith("/") ? codingAddr.substring(0, codingAddr.length() - 1) : codingAddr;
        String loginUrl = baseUrl + "/api/v2/account/login";

        try {
            String encodedPassword = Base64.getEncoder().encodeToString(config.getPassword().getBytes(StandardCharsets.UTF_8));
            String account = URLEncoder.encode(config.getUsername(), StandardCharsets.UTF_8.name());
            String body = "enterprisekey=coding&account=" + account
                    + "&rememberme=false&jcaptcha=&feiepassword="
                    + URLEncoder.encode(encodedPassword, StandardCharsets.UTF_8.name());
            return httpClient.postForm(loginUrl, body);
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException("Failed to encode Coding login parameters", e);
        } catch (Exception e) {
            logger.error("Coding login failed: {}", e.getMessage());
            throw new IllegalStateException("Coding login failed: " + e.getMessage(), e);
        }
    }
}
