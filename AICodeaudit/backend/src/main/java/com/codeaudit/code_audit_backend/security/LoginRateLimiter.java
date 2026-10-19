package com.codeaudit.code_audit_backend.security;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;
import javax.servlet.http.HttpServletRequest;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 登录接口限流（第二类安全整改 · 2026-10）：
 * 1. IP 维度滑动窗口限速（默认 60s 内 20 次）——防脚本撞库/密码喷洒；
 * 2. 账号维度失败锁定（默认连续失败 5 次锁 15 分钟）——防针对单账号爆破；
 *    成功登录即清零。锁定期与超限统一返回 429 且消息模糊化（不区分"账号被锁"
 *    与"IP 超限"，防账号枚举探测）。
 *
 * 实现为进程内存态：单实例部署即刻生效；多实例一致性为后续项（接口语义已按
 * 可替换设计——可换 Redis/MySQL 实现而不动调用方）。
 */
@Slf4j
@Component
public class LoginRateLimiter {

    /** 滑动窗口内的时间戳（毫秒）。 */
    private final Map<String, Deque<Long>> attemptsByIp = new ConcurrentHashMap<String, Deque<Long>>();
    /** 账号连续失败次数。 */
    private final Map<String, Integer> failuresByUsername = new ConcurrentHashMap<String, Integer>();
    /** 账号锁定截止时间戳（毫秒）。 */
    private final Map<String, Long> lockedUntilByUsername = new ConcurrentHashMap<String, Long>();

    @Value("${auth.login.rate.ip-window-seconds:60}")
    private long ipWindowSeconds;

    @Value("${auth.login.rate.ip-max-attempts:20}")
    private int ipMaxAttempts;

    @Value("${auth.login.lock.max-failures:5}")
    private int lockMaxFailures;

    @Value("${auth.login.lock.minutes:15}")
    private long lockMinutes;

    @PostConstruct
    void logConfig() {
        log.info("[登录限流] ipWindow={}s ipMax={} lockAfterFailures={} lockMinutes={}",
                ipWindowSeconds, ipMaxAttempts, lockMaxFailures, lockMinutes);
    }

    /** IP 是否超速（本次调用即计数——无论后续认证成败）。 */
    public boolean isIpRateLimited(String ip, long nowMillis) {
        if (ip == null || ip.isEmpty()) {
            return false;
        }
        Deque<Long> window = attemptsByIp.computeIfAbsent(ip, k -> new ArrayDeque<Long>());
        synchronized (window) {
            prune(window, nowMillis - ipWindowSeconds * 1000L);
            if (window.size() >= ipMaxAttempts) {
                return true;
            }
            window.addLast(nowMillis);
            return false;
        }
    }

    /** 账号当前是否处于锁定期。 */
    public boolean isUsernameLocked(String username, long nowMillis) {
        if (username == null || username.isEmpty()) {
            return false;
        }
        Long until = lockedUntilByUsername.get(username);
        return until != null && until > nowMillis;
    }

    /** 登录失败记账：达到阈值即锁定。 */
    public void recordFailure(String username, long nowMillis) {
        if (username == null || username.isEmpty()) {
            return;
        }
        Integer failures = failuresByUsername.merge(username, 1, Integer::sum);
        if (failures >= lockMaxFailures) {
            lockedUntilByUsername.put(username, nowMillis + lockMinutes * 60_000L);
            failuresByUsername.remove(username);
            log.warn("[登录限流] 账号连续失败 {} 次，锁定 {} 分钟 username={}",
                    lockMaxFailures, lockMinutes, username);
        }
    }

    /** 登录成功：清失败计数（锁定期内的成功不可能发生——调用方先查锁）。 */
    public void recordSuccess(String username) {
        if (username == null || username.isEmpty()) {
            return;
        }
        failuresByUsername.remove(username);
        lockedUntilByUsername.remove(username);
    }

    /** 反代后真实 IP：XFF 首跳，兜底 remoteAddr。 */
    public static String clientIp(HttpServletRequest request) {
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.trim().isEmpty()) {
            int comma = xff.indexOf(',');
            return (comma > 0 ? xff.substring(0, comma) : xff).trim();
        }
        return request.getRemoteAddr();
    }

    private static void prune(Deque<Long> window, long thresholdMillis) {
        Iterator<Long> it = window.iterator();
        while (it.hasNext()) {
            if (it.next() < thresholdMillis) {
                it.remove();
            } else {
                break;
            }
        }
        if (window.isEmpty()) {
            return;
        }
    }
}
