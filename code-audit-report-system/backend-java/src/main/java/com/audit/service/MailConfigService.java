package com.audit.service;

import com.audit.dto.MailConfigDto;
import com.audit.model.MailConfig;
import com.audit.model.User;
import com.audit.repository.MailConfigRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.Date;

@Service
public class MailConfigService {

    @Autowired
    private MailConfigRepository mailConfigRepository;

    @Autowired
    @Lazy
    private SlaReminderScheduleManager slaReminderScheduleManager;

    @Autowired
    @Lazy
    private EmailNotificationService emailNotificationService;

    @Autowired
    @Lazy
    private DingTalkNotificationService dingTalkNotificationService;

    public MailConfig getConfigEntity() {
        return mailConfigRepository.findTopByOrderByUpdatedAtDesc()
                .orElseGet(this::createDefaultConfig);
    }

    public MailConfigDto getConfig() {
        return toDto(getConfigEntity(), false);
    }

    public boolean isEnabled() {
        MailConfig config = mailConfigRepository.findTopByOrderByUpdatedAtDesc().orElse(null);
        return config != null && Boolean.TRUE.equals(config.getEnabled());
    }

    public boolean isDingTalkEnabled() {
        MailConfig config = mailConfigRepository.findTopByOrderByUpdatedAtDesc().orElse(null);
        return config != null && Boolean.TRUE.equals(config.getDingtalkEnabled())
                && StringUtils.hasText(config.getDingtalkWebhookUrl());
    }

    public String getOverdueReminderCron() {
        MailConfig config = getConfigEntity();
        return StringUtils.hasText(config.getOverdueReminderCron())
                ? config.getOverdueReminderCron().trim()
                : "0 0 9 * * ?";
    }

    @Transactional
    public MailConfigDto saveConfig(MailConfigDto dto) {
        if (dto == null) {
            throw new IllegalArgumentException("配置不能为空");
        }
        MailConfig config = getConfigEntity();
        if (dto.getEnabled() != null) {
            config.setEnabled(dto.getEnabled());
        }
        if (StringUtils.hasText(dto.getHost())) {
            config.setHost(dto.getHost().trim());
        }
        if (dto.getPort() != null) {
            if (dto.getPort() < 1 || dto.getPort() > 65535) {
                throw new IllegalArgumentException("端口须在 1-65535 之间");
            }
            config.setPort(dto.getPort());
        }
        if (StringUtils.hasText(dto.getUsername())) {
            config.setUsername(dto.getUsername().trim());
        }
        if (StringUtils.hasText(dto.getPassword())) {
            config.setPassword(dto.getPassword());
        }
        if (dto.getSslEnabled() != null) {
            config.setSslEnabled(dto.getSslEnabled());
        }
        if (dto.getStarttlsEnabled() != null) {
            config.setStarttlsEnabled(dto.getStarttlsEnabled());
        }
        if (StringUtils.hasText(dto.getOverdueReminderCron())) {
            config.setOverdueReminderCron(dto.getOverdueReminderCron().trim());
        }
        if (dto.getDingtalkEnabled() != null) {
            config.setDingtalkEnabled(dto.getDingtalkEnabled());
        }
        if (dto.getDingtalkWebhookUrl() != null) {
            config.setDingtalkWebhookUrl(StringUtils.hasText(dto.getDingtalkWebhookUrl())
                    ? dto.getDingtalkWebhookUrl().trim()
                    : null);
        }
        if (StringUtils.hasText(dto.getDingtalkSecret())) {
            config.setDingtalkSecret(dto.getDingtalkSecret().trim());
        }
        if (dto.getDingtalkAtAll() != null) {
            config.setDingtalkAtAll(dto.getDingtalkAtAll());
        }
        if (dto.getDingtalkAtMobiles() != null) {
            config.setDingtalkAtMobiles(StringUtils.hasText(dto.getDingtalkAtMobiles())
                    ? dto.getDingtalkAtMobiles().trim()
                    : null);
        }

        validateForEnable(config);
        config.setUpdatedAt(new Date());
        MailConfig saved = mailConfigRepository.save(config);
        slaReminderScheduleManager.reschedule();
        return toDto(saved, false);
    }

    public void sendTestEmail(User user) {
        if (user == null || !StringUtils.hasText(user.getEmail())) {
            throw new IllegalArgumentException("当前用户未配置邮箱，无法发送测试邮件");
        }
        boolean sent = emailNotificationService.sendEmail(
                user.getEmail(),
                "邮件配置测试",
                "这是一封来自漏洞管理平台的测试邮件。若您收到此邮件，说明 SMTP 配置正确。");
        if (!sent) {
            throw new IllegalStateException("测试邮件发送失败，请检查 SMTP 配置与授权码");
        }
    }

    public void sendTestDingTalk(User user) {
        String operator = user != null && StringUtils.hasText(user.getUsername())
                ? user.getUsername()
                : "管理员";
        boolean sent = dingTalkNotificationService.sendMarkdown(
                "钉钉通知配置测试",
                "### 钉钉通知配置测试\n\n"
                        + "- 平台：漏洞管理平台\n"
                        + "- 操作人：" + operator + "\n"
                        + "- 结果：如果您收到此消息，说明钉钉机器人配置正确。");
        if (!sent) {
            throw new IllegalStateException("测试钉钉通知发送失败，请检查 Webhook、签名密钥和机器人安全设置");
        }
    }

    private void validateForEnable(MailConfig config) {
        if (Boolean.TRUE.equals(config.getEnabled())) {
            if (!StringUtils.hasText(config.getHost())) {
                throw new IllegalArgumentException("启用邮件前请填写 SMTP 服务器");
            }
            if (!StringUtils.hasText(config.getUsername())) {
                throw new IllegalArgumentException("启用邮件前请填写发件邮箱账号");
            }
            if (!StringUtils.hasText(config.getPassword())) {
                throw new IllegalArgumentException("启用邮件前请填写 SMTP 授权码/密码");
            }
        }
        if (Boolean.TRUE.equals(config.getDingtalkEnabled())
                && !StringUtils.hasText(config.getDingtalkWebhookUrl())) {
            throw new IllegalArgumentException("启用钉钉通知前请填写机器人 Webhook 地址");
        }
    }

    private MailConfig createDefaultConfig() {
        MailConfig config = new MailConfig();
        config.setEnabled(false);
        config.setHost("smtp.163.com");
        config.setPort(465);
        config.setSslEnabled(true);
        config.setStarttlsEnabled(false);
        config.setOverdueReminderCron("0 0 9 * * ?");
        config.setDingtalkEnabled(false);
        config.setDingtalkAtAll(false);
        Date now = new Date();
        config.setCreatedAt(now);
        config.setUpdatedAt(now);
        return mailConfigRepository.save(config);
    }

    private MailConfigDto toDto(MailConfig config, boolean includePassword) {
        MailConfigDto dto = new MailConfigDto();
        dto.setId(config.getId());
        dto.setEnabled(config.getEnabled());
        dto.setHost(config.getHost());
        dto.setPort(config.getPort());
        dto.setUsername(config.getUsername());
        dto.setPasswordConfigured(StringUtils.hasText(config.getPassword()));
        if (includePassword) {
            dto.setPassword(config.getPassword());
        } else {
            dto.setPassword(null);
        }
        dto.setSslEnabled(config.getSslEnabled());
        dto.setStarttlsEnabled(config.getStarttlsEnabled());
        dto.setOverdueReminderCron(config.getOverdueReminderCron());
        dto.setDingtalkEnabled(config.getDingtalkEnabled());
        dto.setDingtalkWebhookUrl(config.getDingtalkWebhookUrl());
        dto.setDingtalkSecretConfigured(StringUtils.hasText(config.getDingtalkSecret()));
        dto.setDingtalkSecret(null);
        dto.setDingtalkAtAll(config.getDingtalkAtAll());
        dto.setDingtalkAtMobiles(config.getDingtalkAtMobiles());
        return dto;
    }
}
