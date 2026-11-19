package com.codeaudit.code_audit_backend.scan.inventory;

import org.springframework.util.AntPathMatcher;

import java.util.ArrayList;
import java.util.List;

/**
 * TODO-212/PR-C（TODO-215）：拦截器覆盖矩阵计算器——注册表 × 入口路由 → 三态判定。
 *
 * <p>三态语义（方案 §4.3 / KD7）：</p>
 * <ul>
 *   <li>COVERED——至少一条注册的 include 匹配该路由且未被其 exclude 排除；</li>
 *   <li>EXCLUDED——存在 include 匹配但全部被各自 exclude 排除（显式放行）；</li>
 *   <li>UNKNOWN——无任何注册的 include 匹配（提取面外/路由缺失）——退回 LLM 检索路径，
 *       语义上不代表「无防护」。</li>
 * </ul>
 *
 * <p>匹配用 Spring {@link AntPathMatcher}（与生产框架同一语义）；入口路由中的
 * {@code {id}} 路径变量按字面段参与匹配（对 {@code /api/**} 等模式的判定正确）。</p>
 */
public final class AuthzCoverageComputer {
    public static final String VERSION = "authz-path-candidate/1";

    public enum Coverage { COVERED, EXCLUDED, UNKNOWN }

    /** 单入口覆盖判定结果（附命中注册明细——prompt 事实与调试两用）。 */
    public static final class Verdict {
        private final Coverage coverage;
        private final List<AuthzControlRegistry.Registration> matched;

        Verdict(Coverage coverage, List<AuthzControlRegistry.Registration> matched) {
            this.coverage = coverage;
            this.matched = matched;
        }

        public Coverage coverage() {
            return coverage;
        }

        public List<AuthzControlRegistry.Registration> matched() {
            return matched;
        }
    }

    private static final AntPathMatcher MATCHER = new AntPathMatcher();

    private AuthzCoverageComputer() {
    }

    public static Verdict coverageOf(String route, AuthzControlRegistry registry) {
        if (registry == null || registry.isEmpty() || route == null || route.trim().isEmpty()) {
            return new Verdict(Coverage.UNKNOWN, new ArrayList<AuthzControlRegistry.Registration>());
        }
        String normalizedRoute = normalizeRoute(route);
        if (normalizedRoute.isEmpty()) {
            return new Verdict(Coverage.UNKNOWN, new ArrayList<AuthzControlRegistry.Registration>());
        }
        List<AuthzControlRegistry.Registration> covering = new ArrayList<AuthzControlRegistry.Registration>();
        boolean anyIncludeMatch = false;
        for (AuthzControlRegistry.Registration reg : registry.registrations()) {
            boolean includeMatch = false;
            for (String include : reg.includePatterns()) {
                if (MATCHER.match(normalizePattern(include), normalizedRoute)) {
                    includeMatch = true;
                    break;
                }
            }
            if (!includeMatch) {
                continue;
            }
            anyIncludeMatch = true;
            boolean excluded = false;
            for (String exclude : reg.excludePatterns()) {
                if (MATCHER.match(normalizePattern(exclude), normalizedRoute)) {
                    excluded = true;
                    break;
                }
            }
            if (!excluded) {
                covering.add(reg);
            }
        }
        if (!covering.isEmpty()) {
            return new Verdict(Coverage.COVERED, covering);
        }
        return new Verdict(anyIncludeMatch ? Coverage.EXCLUDED : Coverage.UNKNOWN,
                new ArrayList<AuthzControlRegistry.Registration>());
    }

    /** 路由归一：补前导斜杠；去查询串与末尾斜杠（保留根路径 "/"）。 */
    public static String normalizeRoute(String route) {
        String r = route.trim();
        int query = r.indexOf('?');
        if (query >= 0) {
            r = r.substring(0, query);
        }
        if (!r.startsWith("/")) {
            r = "/" + r;
        }
        while (r.length() > 1 && r.endsWith("/")) {
            r = r.substring(0, r.length() - 1);
        }
        return r;
    }

    /** 模式归一：补前导斜杠（拦截器常写 "api/**" 省略斜杠的形态容错）。 */
    public static String normalizePattern(String pattern) {
        String p = pattern.trim();
        return p.startsWith("/") ? p : "/" + p;
    }
}
