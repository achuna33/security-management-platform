package com.codeaudit.code_audit_backend.engine;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class EngineRegistrySweeper {

    private static final Logger log = LoggerFactory.getLogger(EngineRegistrySweeper.class);

    private final EngineRegistryService registryService;
    private final EngineRegistryProperties properties;

    public EngineRegistrySweeper(EngineRegistryService registryService,
                                 EngineRegistryProperties properties) {
        this.registryService = registryService;
        this.properties = properties;
    }

    @Scheduled(fixedDelayString = "${engine.registry.sweep-interval-ms:30000}")
    public void sweep() {
        if (!properties.isEnabled()) {
            return;
        }
        try {
            int marked = registryService.sweepOffline(registryService.now());
            int purged = registryService.purgeOldEvents(registryService.now());
            int droppedInstances = registryService.purgeStaleOfflineInstances(registryService.now());
            if (marked > 0 || purged > 0 || droppedInstances > 0) {
                log.info("engine registry sweep markedOffline={} purgedEvents={} droppedOfflineInstances={}",
                        marked, purged, droppedInstances);
            }
        } catch (Exception e) {
            log.warn("engine registry sweep failed: {}", e.getMessage());
        }
    }
}
