package com.audit.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
public class EmailNotificationService {
    private static final Logger logger = LoggerFactory.getLogger(EmailNotificationService.class);

    @Autowired
    private MailConfigService mailConfigService;

    @Autowired
    private DynamicMailSenderFactory mailSenderFactory;

    public boolean sendEmail(String to, String subject, String body) {
        if (!mailConfigService.isEnabled() || to == null || to.trim().isEmpty()) {
            logger.info("Email skipped (enabled={}, recipient={}): {}",
                    mailConfigService.isEnabled(), to, subject);
            return false;
        }
        JavaMailSender mailSender = mailSenderFactory.getCurrentSender();
        if (mailSender == null) {
            logger.info("Email skipped (mail sender unavailable): {}", subject);
            return false;
        }
        try {
            String fromAddress = mailConfigService.getConfigEntity().getUsername();
            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(fromAddress);
            message.setTo(to);
            message.setSubject("[漏洞管理平台] " + subject);
            message.setText(body);
            mailSender.send(message);
            logger.info("Email sent to {}: {}", to, subject);
            return true;
        } catch (Exception e) {
            logger.warn("Failed to send email to {}: {}", to, e.getMessage());
            return false;
        }
    }
}
