package com.audit.service;

import com.audit.dto.NotificationDto;
import com.audit.model.Notification;
import com.audit.model.User;
import com.audit.repository.NotificationRepository;
import com.audit.repository.UserRepository;
import com.audit.util.RoleConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Date;
import java.util.Arrays;
import java.util.List;

@Service
public class NotificationService {
    private static final Logger logger = LoggerFactory.getLogger(NotificationService.class);

    @Autowired
    private NotificationRepository notificationRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private EmailNotificationService emailNotificationService;

    @Autowired
    private DingTalkNotificationService dingTalkNotificationService;

    public void notifyUser(Long userId, String type, String title, String content,
                           String relatedType, Long relatedId) {
        if (userId == null) {
            return;
        }
        Notification notification = new Notification();
        notification.setUserId(userId);
        notification.setType(type);
        notification.setTitle(title);
        notification.setContent(content);
        notification.setRelatedType(relatedType);
        notification.setRelatedId(relatedId);
        notification.setRead(false);
        notification.setCreatedAt(new Date());
        notificationRepository.save(notification);

        userRepository.findById(userId).ifPresent(user -> {
            if (user.getEmail() != null && !user.getEmail().trim().isEmpty()) {
                emailNotificationService.sendEmail(user.getEmail(), title, content);
            }
            dingTalkNotificationService.sendNotification(
                    title,
                    "接收人：" + user.getUsername() + "\n\n" + content);
        });
        logger.debug("Notification created for user {}: {}", userId, title);
    }

    public Page<NotificationDto> getNotifications(User user, int page, int size) {
        Page<Notification> result = notificationRepository.findByUserIdOrderByCreatedAtDesc(
                user.getId(), PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 50)));
        return result.map(this::toDto);
    }

    public long getUnreadCount(User user) {
        return notificationRepository.countByUserIdAndReadFalse(user.getId());
    }

    @Transactional
    public void markAsRead(User user, Long notificationId) {
        notificationRepository.findById(notificationId).ifPresent(n -> {
            if (n.getUserId().equals(user.getId())) {
                n.setRead(true);
                notificationRepository.save(n);
            }
        });
    }

    @Transactional
    public void markAllAsRead(User user) {
        List<Notification> unread = notificationRepository
                .findByUserIdAndReadFalseOrderByCreatedAtDesc(user.getId(), PageRequest.of(0, 200))
                .getContent();
        unread.forEach(n -> n.setRead(true));
        notificationRepository.saveAll(unread);
    }

    public void notifySuperAdmins(String type, String title, String content,
                                  String relatedType, Long relatedId) {
        userRepository.findByRoleIn(Arrays.asList(
                        RoleConstants.SUPER_ADMIN,
                        RoleConstants.CODE_AUDITOR,
                        RoleConstants.PENETRATION_TESTER))
                .stream()
                .forEach(u -> notifyUser(u.getId(), type, title, content, relatedType, relatedId));
    }

    private NotificationDto toDto(Notification n) {
        return new NotificationDto(
                n.getId(), n.getType(), n.getTitle(), n.getContent(),
                n.getRelatedType(), n.getRelatedId(), n.getRead(), n.getCreatedAt());
    }
}
