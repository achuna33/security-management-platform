package com.audit.service;

import com.audit.dto.SlaReminderRunResultDto;
import com.audit.model.Vulnerability;
import com.audit.repository.UserRepository;
import com.audit.repository.VulnerabilityRepository;
import com.audit.util.DateUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

@Service
public class OverdueReminderScheduler {
    private static final Logger logger = LoggerFactory.getLogger(OverdueReminderScheduler.class);

    @Autowired
    private VulnerabilityRepository vulnerabilityRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private NotificationService notificationService;

    @Autowired
    private MailConfigService mailConfigService;

    public SlaReminderRunResultDto runReminders() {
        logger.info("Running overdue/due-soon vulnerability reminder job");
        SlaReminderRunResultDto result = new SlaReminderRunResultDto();
        result.setMailEnabled(mailConfigService.isEnabled());
        result.setNotifiedRecipients(new ArrayList<>());

        List<Vulnerability> active = vulnerabilityRepository.findActiveWithDueDate();

        LocalDate today = LocalDate.now();
        LocalDate tomorrow = today.plusDays(1);
        int overdueCount = 0;
        int dueSoonCount = 0;

        for (Vulnerability v : active) {
            LocalDate due = v.getDueDateValue();
            if (due == null) {
                continue;
            }
            Set<Long> notifiedUsers = new HashSet<>();
            if (due.isBefore(today)) {
                overdueCount++;
                notifyAssigneeAndOwner(v, "overdue",
                        "漏洞已超期",
                        String.format("漏洞「%s」（%s）已于 %s 超期，请尽快处理。",
                                v.getName(), v.getSystemName(), v.getDueDate()),
                        notifiedUsers, result.getNotifiedRecipients());
            } else if (due.equals(today) || due.equals(tomorrow)) {
                dueSoonCount++;
                notifyAssigneeAndOwner(v, "due_soon",
                        "漏洞即将到期",
                        String.format("漏洞「%s」（%s）将于 %s 到期，请及时处理。",
                                v.getName(), v.getSystemName(), v.getDueDate()),
                        notifiedUsers, result.getNotifiedRecipients());
            }
        }
        result.setOverdueCount(overdueCount);
        result.setDueSoonCount(dueSoonCount);
        logger.info("Reminder job done: overdue={}, dueSoon={}, recipients={}",
                overdueCount, dueSoonCount, result.getNotifiedRecipients());
        return result;
    }

    private void notifyAssigneeAndOwner(Vulnerability v, String type, String title, String content,
                                        Set<Long> notifiedUsers, List<String> recipientLog) {
        if (v.getAssigneeId() != null && notifiedUsers.add(v.getAssigneeId())) {
            notificationService.notifyUser(v.getAssigneeId(), type, title, content, "vulnerability", v.getId());
            appendRecipient(recipientLog, v.getAssigneeId());
        }
        if (StringUtils.hasText(v.getSystemOwner())) {
            userRepository.findByUsername(v.getSystemOwner()).ifPresent(owner -> {
                if (notifiedUsers.add(owner.getId())) {
                    notificationService.notifyUser(owner.getId(), type, title, content, "vulnerability", v.getId());
                    appendRecipient(recipientLog, owner.getId());
                }
            });
        }
    }

    private void appendRecipient(List<String> recipientLog, Long userId) {
        userRepository.findById(userId).ifPresent(user -> {
            recipientLog.add(user.getUsername() + " <" + user.getEmail() + ">");
        });
    }
}
