package com.audit.service;

import com.audit.model.MailConfig;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
public class DingTalkNotificationService {

    private static final Logger logger = LoggerFactory.getLogger(DingTalkNotificationService.class);

    @Autowired
    private MailConfigService mailConfigService;

    @Autowired
    private ObjectMapper objectMapper;

    public boolean sendMarkdown(String title, String markdownText) {
        MailConfig config = mailConfigService.getConfigEntity();
        if (!mailConfigService.isDingTalkEnabled()) {
            logger.info("DingTalk skipped (disabled): {}", title);
            return false;
        }
        try {
            String webhookUrl = buildSignedWebhookUrl(config);
            Map<String, Object> payload = new HashMap<>();
            payload.put("msgtype", "markdown");

            Map<String, String> markdown = new HashMap<>();
            markdown.put("title", StringUtils.hasText(title) ? title : "漏洞管理平台提醒");
            markdown.put("text", normalizeMarkdown(markdownText));
            payload.put("markdown", markdown);

            Map<String, Object> at = new HashMap<>();
            at.put("atMobiles", parseAtMobiles(config.getDingtalkAtMobiles()));
            at.put("isAtAll", Boolean.TRUE.equals(config.getDingtalkAtAll()));
            payload.put("at", at);

            byte[] body = objectMapper.writeValueAsBytes(payload);
            HttpURLConnection connection = (HttpURLConnection) new URL(webhookUrl).openConnection();
            connection.setRequestMethod("POST");
            connection.setConnectTimeout(5000);
            connection.setReadTimeout(8000);
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
            try (OutputStream outputStream = connection.getOutputStream()) {
                outputStream.write(body);
            }

            int status = connection.getResponseCode();
            JsonNode response = objectMapper.readTree(
                    status >= 200 && status < 300
                            ? connection.getInputStream()
                            : connection.getErrorStream());
            int errcode = response.path("errcode").asInt(-1);
            if (status >= 200 && status < 300 && errcode == 0) {
                logger.info("DingTalk notification sent: {}", title);
                return true;
            }
            logger.warn("DingTalk notification failed: status={}, response={}", status, response.toString());
            return false;
        } catch (Exception e) {
            logger.warn("DingTalk notification failed: {}", e.getMessage());
            return false;
        }
    }

    public boolean sendNotification(String title, String content) {
        String text = "### " + (StringUtils.hasText(title) ? title : "漏洞管理平台提醒")
                + "\n\n"
                + (StringUtils.hasText(content) ? content.trim() : "您有一条新的漏洞提醒。");
        return sendMarkdown(title, text);
    }

    private String buildSignedWebhookUrl(MailConfig config) throws Exception {
        String webhookUrl = config.getDingtalkWebhookUrl().trim();
        if (!StringUtils.hasText(config.getDingtalkSecret())) {
            return webhookUrl;
        }
        long timestamp = System.currentTimeMillis();
        String secret = config.getDingtalkSecret().trim();
        String stringToSign = timestamp + "\n" + secret;
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String sign = URLEncoder.encode(
                Base64.getEncoder().encodeToString(mac.doFinal(stringToSign.getBytes(StandardCharsets.UTF_8))),
                "UTF-8");
        return webhookUrl + (webhookUrl.contains("?") ? "&" : "?")
                + "timestamp=" + timestamp
                + "&sign=" + sign;
    }

    private String normalizeMarkdown(String markdownText) {
        String text = StringUtils.hasText(markdownText)
                ? markdownText.trim()
                : "### 漏洞管理平台提醒\n\n您有一条新的漏洞提醒。";
        if (!text.contains("漏洞管理平台")) {
            text = text + "\n\n> 来源：漏洞管理平台";
        }
        return text;
    }

    private List<String> parseAtMobiles(String atMobiles) {
        List<String> mobiles = new ArrayList<>();
        if (!StringUtils.hasText(atMobiles)) {
            return mobiles;
        }
        String[] parts = atMobiles.split(",");
        for (String part : parts) {
            String mobile = part.trim();
            if (StringUtils.hasText(mobile)) {
                mobiles.add(mobile);
            }
        }
        return mobiles;
    }
}
