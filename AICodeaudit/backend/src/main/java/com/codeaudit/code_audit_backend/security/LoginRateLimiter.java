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

    /**
     * 2026-11-06 权限排查：受信反代清单（逗号分隔 IP，默认空=完全不信 X-Forwarded-For）。
     * XFF 首段由客户端任意伪造——无条件采信时每请求换一个随机 XFF 即可刷新限速窗口，
     * IP 限流形同虚设。仅当直连对端（remoteAddr）在受信清单内才从 XFF 还原真实客户端
     * IP（自右向左跳过受信段，取第一个非受信项；全受信取最左）。
     */
    @Value("${auth.login.rate.trusted-proxies:}")
    private String trustedProxiesConfig;

    private volatile java.util.Set<String> trustedProxies = java.util.Collections.emptySet();

    @PostConstruct
    void logConfig() {
        java.util.Set<String> parsed = new java.util.HashSet<String>();
        if (trustedProxiesConfig != null) {
            for (String part : trustedProxiesConfig.split(",")) {
                String v = part.trim();
                if (!v.isEmpty()) {
                    parsed.add(v);
                }
            }
        }
        trustedProxies = java.util.Collections.unmodifiableSet(parsed);
        log.info("[登录限流] ipWindow={}s ipMax={} lockAfterFailures={} lockMinutes={} trustedProxies={}",
                ipWindowSeconds, ipMaxAttempts, lockMaxFailures, lockMinutes, trustedProxies);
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
        String key = lockKey(username);
        if (key == null) {
            return false;
        }
        Long until = lockedUntilByUsername.get(key);
        return until != null && until > nowMillis;
    }

    /** 登录失败记账：达到阈值即锁定。 */
    public void recordFailure(String username, long nowMillis) {
        String key = lockKey(username);
        if (key == null) {
            return;
        }
        Integer failures = failuresByUsername.merge(key, 1, Integer::sum);
        if (failures >= lockMaxFailures) {
            lockedUntilByUsername.put(key, nowMillis + lockMinutes * 60_000L);
            failuresByUsername.remove(key);
            log.warn("[登录限流] 账号连续失败 {} 次，锁定 {} 分钟 username={}",
                    lockMaxFailures, lockMinutes, key);
        }
    }

    /** 登录成功：清失败计数（锁定期内的成功不可能发生——调用方先查锁）。 */
    public void recordSuccess(String username) {
        String key = lockKey(username);
        if (key == null) {
            return;
        }
        failuresByUsername.remove(key);
        lockedUntilByUsername.remove(key);
    }

    /**
     * 账号锁定记账键：trim + 小写归一（2026-11-06 权限排查修复）。
     * MySQL 默认 ci 排序规则下 {@code Admin/aDmin/ADmin} 与 {@code admin} 是同一账号，
     * 按提交原串分别记账时每个大小写变体独享失败额度，单账号锁定永远无法累积。
     */
    private static String lockKey(String username) {
        if (username == null) {
            return null;
        }
        String trimmed = username.trim();
        return trimmed.isEmpty() ? null : trimmed.toLowerCase(java.util.Locale.ROOT);
    }

    /**
     * 反代后真实客户端 IP（2026-11-06 权限排查修复：XFF 采信改为受信代理门控）。
     * 仅当直连对端（remoteAddr）配置在 {@code auth.login.rate.trusted-proxies} 时才
     * 从 XFF 还原：自右向左跳过受信段，取第一个非受信项（单层 nginx
     * proxy_add_x_forwarded_for 场景即真实客户端）；否则忽略 XFF 用 remoteAddr——
     * 首段 XFF 客户端可控，无条件采信等于允许伪造轮换刷限速窗口。
     */
    public String resolveClientIp(HttpServletRequest request) {
        String remoteAddr = request.getRemoteAddr();
        if (remoteAddr == null || !trustedProxies.contains(remoteAddr)) {
            return remoteAddr != null ? remoteAddr : "";
        }
        String xff = request.getHeader("X-Forwarded-For");
        if (xff == null || xff.trim().isEmpty()) {
            return remoteAddr;
        }
        String[] hops = xff.split(",");
        for (int i = hops.length - 1; i >= 0; i--) {
            String hop = hops[i].trim();
            if (hop.isEmpty()) {
                continue;
            }
            if (!trustedProxies.contains(hop)) {
                return hop;
            }
        }
        return hops.length > 0 ? hops[0].trim() : remoteAddr;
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
