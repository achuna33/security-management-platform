package com.audit.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.TaskScheduler;
import org.springframework.scheduling.support.CronTrigger;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;
import java.util.concurrent.ScheduledFuture;

@Component
public class SlaReminderScheduleManager {
    private static final Logger logger = LoggerFactory.getLogger(SlaReminderScheduleManager.class);

    @Autowired
    private TaskScheduler taskScheduler;

    @Autowired
    private MailConfigService mailConfigService;

    @Autowired
    private OverdueReminderScheduler overdueReminderScheduler;

    private ScheduledFuture<?> scheduledFuture;

    @PostConstruct
    public void init() {
        reschedule();
    }

    public synchronized void reschedule() {
        if (scheduledFuture != null) {
            scheduledFuture.cancel(false);
        }
        String cron = mailConfigService.getOverdueReminderCron();
        scheduledFuture = taskScheduler.schedule(
                overdueReminderScheduler::runReminders,
                new CronTrigger(cron));
        logger.info("SLA reminder scheduled with cron: {}", cron);
    }
}
