package com.audit.service;

import com.audit.model.MailConfig;
import com.audit.repository.MailConfigRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.Properties;

@Service
public class DynamicMailSenderFactory {

    @Autowired
    private MailConfigRepository mailConfigRepository;

    public JavaMailSender createSender(MailConfig config) {
        if (config == null || !StringUtils.hasText(config.getHost())) {
            return null;
        }
        JavaMailSenderImpl sender = new JavaMailSenderImpl();
        sender.setHost(config.getHost().trim());
        sender.setPort(config.getPort() != null ? config.getPort() : 465);
        sender.setUsername(StringUtils.hasText(config.getUsername()) ? config.getUsername().trim() : null);
        sender.setPassword(config.getPassword());
        sender.setDefaultEncoding(StandardCharsets.UTF_8.name());

        Properties props = sender.getJavaMailProperties();
        props.put("mail.transport.protocol", "smtp");
        props.put("mail.smtp.auth", "true");
        boolean ssl = config.getSslEnabled() == null || config.getSslEnabled();
        boolean startTls = Boolean.TRUE.equals(config.getStarttlsEnabled());
        props.put("mail.smtp.ssl.enable", String.valueOf(ssl));
        props.put("mail.smtp.starttls.enable", String.valueOf(startTls));
        if (ssl && StringUtils.hasText(config.getHost())) {
            props.put("mail.smtp.ssl.trust", config.getHost().trim());
            props.put("mail.smtp.ssl.protocols", "TLSv1.2");
            props.put("mail.smtp.socketFactory.port", String.valueOf(sender.getPort()));
            props.put("mail.smtp.socketFactory.class", "javax.net.ssl.SSLSocketFactory");
            props.put("mail.smtp.socketFactory.fallback", "false");
        }
        return sender;
    }

    public JavaMailSender getCurrentSender() {
        return mailConfigRepository.findTopByOrderByUpdatedAtDesc()
                .filter(cfg -> Boolean.TRUE.equals(cfg.getEnabled()))
                .map(this::createSender)
                .orElse(null);
    }
}
