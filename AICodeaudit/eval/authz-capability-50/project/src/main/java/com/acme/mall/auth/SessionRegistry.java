package com.acme.mall.auth;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * 账号登出与改密后的登录态登记。
 */
@Service
public class SessionRegistry {

    private static final Logger log = LoggerFactory.getLogger(SessionRegistry.class);

    private final SessionRegistryMapper sessionRegistryMapper;

    public SessionRegistry(SessionRegistryMapper sessionRegistryMapper) {
        this.sessionRegistryMapper = sessionRegistryMapper;
    }

    /**
     * 账号级登记：该账号后续需要重新登录。
     */
    public void markSignedOut(Long uid) {
        sessionRegistryMapper.insertRevocation(uid, "ALL");
        log.info("account logout registered, uid={}", uid);
    }

    /**
     * 单令牌登记：网页会话退出时调用。
     */
    public void markTokenSignedOut(Long uid, String jti) {
        sessionRegistryMapper.insertRevocation(uid, jti);
        log.info("token logout registered, uid={}, jti={}", uid, jti);
    }
}
