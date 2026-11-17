package com.codeaudit.code_audit_backend.audit.ai.rag;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 查询侧中英安全术语同义扩展（A1）：中文查询 token/词组 → 英文代码词元。
 *
 * <p>确定性映射表（代码常量维护，不经过 LLM）：中文审计查询对英文源码的召回缺口
 * 由本表补齐——「鉴权在哪里做的」可经 鉴权→auth 命中 AuthInterceptor/SecurityConfig。
 * 仅查询侧扩展（{@code LocalKeywordRagRetriever} 查询 token 出口调用），索引侧不扩，
 * 防倒排膨胀。词组级键在原始查询串上做包含匹配（规避 CJK bigram 切分破坏词形，
 * 如「拦截器」切为 拦截/截器 后词形不复存在）。</p>
 */
final class SecurityTermSynonyms {

    private SecurityTermSynonyms() {
    }

    /** 词组级：原始查询串包含即命中。 */
    private static final Map<String, List<String>> PHRASES = new LinkedHashMap<String, List<String>>();

    /** 双字词级：bigram token 精确命中。 */
    private static final Map<String, List<String>> BIGRAMS = new LinkedHashMap<String, List<String>>();

    static {
        phrase("拦截器", "interceptor");
        phrase("过滤器", "filter");
        phrase("水平越权", "idor", "ownership");
        phrase("垂直越权", "privilege", "escalation");
        phrase("越权访问", "idor", "access", "control");
        phrase("会话固定", "session", "fixation");
        phrase("弱口令", "weak", "password");
        phrase("敏感数据", "sensitive", "data");
        phrase("敏感信息", "sensitive", "information");
        phrase("逻辑漏洞", "business", "logic");
        phrase("业务逻辑", "business", "logic");
        phrase("命令执行", "command", "exec");
        phrase("反序列化", "deserialization");
        phrase("跨站脚本", "xss");
        phrase("跨站请求", "csrf");
        phrase("鉴权绕过", "auth", "bypass");
        phrase("权限校验", "permission", "check");
        phrase("硬编码", "hardcoded");

        bigram("鉴权", "auth");
        bigram("认证", "authentication");
        bigram("授权", "authorization");
        bigram("权限", "permission");
        bigram("越权", "idor", "ownership");
        bigram("属主", "owner", "ownership");
        bigram("会话", "session");
        bigram("密码", "password");
        bigram("口令", "password");
        bigram("令牌", "token");
        bigram("密钥", "secret", "key");
        bigram("配置", "config");
        bigram("网关", "gateway");
        bigram("校验", "verify", "validation");
        bigram("验证", "verify");
        bigram("事务", "transaction");
        bigram("竞态", "race");
        bigram("角色", "role");
        bigram("登录", "login");
        bigram("匿名", "anonymous");
        bigram("注入", "injection");
        bigram("泄露", "leak", "exposure");
        bigram("泄漏", "leak");
        bigram("加密", "encryption");
        bigram("签名", "signature");
        bigram("日志", "log");
        bigram("查询", "query");
        bigram("上传", "upload");
        bigram("下载", "download");
        bigram("拦截", "interceptor");
        bigram("过滤", "filter");
        bigram("状态", "state");
    }

    /**
     * 计算同义扩展词元（英文，小写）：词组包含匹配 + bigram token 精确匹配。
     * 只返回原 token 集不含的新增部分，调用方直接并入查询 token 集。
     */
    static Set<String> expand(String rawQuery, Set<String> queryTokens) {
        Set<String> extras = new LinkedHashSet<String>();
        if (rawQuery != null) {
            for (Map.Entry<String, List<String>> e : PHRASES.entrySet()) {
                if (rawQuery.contains(e.getKey())) {
                    extras.addAll(e.getValue());
                }
            }
        }
        if (queryTokens != null) {
            for (Map.Entry<String, List<String>> e : BIGRAMS.entrySet()) {
                if (queryTokens.contains(e.getKey())) {
                    extras.addAll(e.getValue());
                }
            }
        }
        if (queryTokens != null) {
            extras.removeAll(queryTokens);
        }
        return extras;
    }

    private static void phrase(String zh, String... en) {
        PHRASES.put(zh, Arrays.asList(en));
    }

    private static void bigram(String zh, String... en) {
        BIGRAMS.put(zh, Arrays.asList(en));
    }
}
