package com.codeaudit.code_audit_backend.analysis.chain.identity;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import lombok.extern.slf4j.Slf4j;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 链身份唯一函数（TODO-153/PR-A，INV-7 收口）。
 * <p>
 * chainId 的 sinkRef 一律取「链末节点的规范化键」（terminal 口径），不取 finding 的
 * file+method——枚举链的 sink 天生是末节点，SAST 链的末节点就是它命中的 sink 方法；
 * finding sink 只用于展示/证据（{@code audit_chain.sink_*}），不参与身份。
 * 所有适配器/枚举器不再各自计算 chainId，统一委托本类。
 * <ul>
 *   <li>terminal 解析：{@code chain.terminalKey} → 末边 {@code to} →（单节点）{@code chain.sink}；</li>
 *   <li>节点序列：首边 from + 各边 to（单节点 = [terminal]）；</li>
 *   <li>不变式：同一物理链从 snapshot / PHP envelope / worker v2 / 图枚举任一路径
 *       {@link #chainId(AuditChain)} 相等；行号变化不改变 chainId；单节点链成立；</li>
 *   <li>terminalKey 缺失（遗留数据）时回退旧算法（finding sink 口径）并告警，不抛异常。</li>
 * </ul>
 * 实现约束：backend-scan-orch 仅 JDK 8；纯静态、不依赖 Spring 容器；异常不外抛。
 */
@Slf4j
public final class ChainIdentity {

    private ChainIdentity() {
    }

    /**
     * 链末节点 MethodRef：末边 to →（单节点）sink。null 安全（返回 null）。
     * 不按 method 是否空白过滤——不可解析的 terminal 让 {@link #terminalKey(AuditChain)}
     * 诚实地返回 null（保留原身份并告警），不静默换引用。
     */
    public static MethodRef terminal(AuditChain chain) {
        if (chain == null) {
            return null;
        }
        List<AuditChainEdge> edges = chain.getEdges();
        if (edges != null && !edges.isEmpty()) {
            AuditChainEdge last = edges.get(edges.size() - 1);
            if (last != null && last.getTo() != null) {
                return last.getTo();
            }
        }
        return chain.getSink();
    }

    /** 链末节点规范键：terminalKey 字段优先（单节点链唯一来源），否则由末边/sink 推导。 */
    public static String terminalKey(AuditChain chain) {
        if (chain == null) {
            return null;
        }
        if (StringUtils.hasText(chain.getTerminalKey())) {
            return chain.getTerminalKey().trim();
        }
        MethodRef terminal = terminal(chain);
        if (terminal == null) {
            return null;
        }
        try {
            return ChainNormalizer.canonicalMethodKey(terminal);
        } catch (Exception e) {
            log.warn("链末节点规范键计算失败（terminal 不可解析），terminalKey 置空：{}", e.getMessage());
            return null;
        }
    }

    /**
     * 节点序列：首边 from + 各边 to；单节点（零边）= [terminal]。
     * 不过滤不可解析节点（method 空白）——身份计算须诚实失败（normalize 保留原值），
     * 占位符口径见 {@link #nodeKeys(AuditChain)}。
     */
    public static List<MethodRef> nodes(AuditChain chain) {
        if (chain == null) {
            return Collections.emptyList();
        }
        List<MethodRef> nodes = new ArrayList<MethodRef>();
        List<AuditChainEdge> edges = chain.getEdges();
        if (edges != null) {
            for (AuditChainEdge edge : edges) {
                if (edge == null) {
                    continue;
                }
                if (nodes.isEmpty() && edge.getFrom() != null) {
                    nodes.add(edge.getFrom());
                }
                if (edge.getTo() != null) {
                    nodes.add(edge.getTo());
                }
            }
        }
        if (nodes.isEmpty()) {
            // 零边（单节点链）：节点即 terminal。terminalKey 字段优先——finding sink 与链末节点
            // 不是同一身份（terminal 口径的核心），缺失时才退 sink（遗留形态，告警口径见 normalize）
            String key = terminalKey(chain);
            if (key != null) {
                nodes.add(MethodRef.builder().method(key).build());
            } else {
                MethodRef terminal = terminal(chain);
                if (terminal != null) {
                    nodes.add(terminal);
                }
            }
        }
        return nodes;
    }

    /**
     * 链身份（terminal 口径）：{@code ChainNormalizer.chainId(terminal, nodes)}。
     * 不可算（terminal/节点缺失）时保留原 chainId 并告警，不抛异常。
     */
    public static String chainId(AuditChain chain) {
        if (chain == null) {
            return null;
        }
        String key = terminalKey(chain);
        if (key == null) {
            log.warn("链身份不可算（terminalKey 与末边/sink 均缺失），保留原 chainId：{}", chain.getChainId());
            return chain.getChainId();
        }
        try {
            return ChainNormalizer.chainId(MethodRef.builder().method(key).build(), nodes(chain));
        } catch (Exception e) {
            log.warn("链身份计算失败，保留原 chainId：{}", e.getMessage());
            return chain.getChainId();
        }
    }

    /**
     * 复制并重算 chainId/terminalKey（幂等）。不可算时原样返回并告警——适配器对遗留
     * 形态的链不因身份缺失而拒绝物化。
     */
    public static AuditChain normalize(AuditChain chain) {
        if (chain == null) {
            return null;
        }
        String key = terminalKey(chain);
        if (key == null) {
            log.warn("链归一化失败（terminalKey 不可推导，疑似遗留单节点链无 terminalKey），保留原身份：{}",
                    chain.getChainId());
            return chain;
        }
        String recomputed;
        try {
            recomputed = ChainNormalizer.chainId(MethodRef.builder().method(key).build(), nodes(chain));
        } catch (Exception e) {
            log.warn("链归一化失败（节点序列不可归一），保留原身份：{}", e.getMessage());
            return chain;
        }
        if (key.equals(chain.getTerminalKey()) && recomputed.equals(chain.getChainId())) {
            return chain; // 幂等短路（已归一）
        }
        return chain.toBuilder()
                .chainId(recomputed)
                .terminalKey(key)
                .build();
    }

    /**
     * 节点规范键序列（对拍/审计用）。不可解析节点记 "?"（调用方按 IDENTITY_UNRESOLVED 分类），
     * 不抛异常。
     */
    public static List<String> nodeKeys(AuditChain chain) {
        List<MethodRef> refs = nodes(chain);
        List<String> keys = new ArrayList<String>(refs.size());
        for (MethodRef ref : refs) {
            try {
                keys.add(ChainNormalizer.canonicalMethodKey(ref));
            } catch (Exception e) {
                log.debug("链节点键不可解析，记占位符 ?：{}", e.getMessage());
                keys.add("?");
            }
        }
        return keys;
    }
}
