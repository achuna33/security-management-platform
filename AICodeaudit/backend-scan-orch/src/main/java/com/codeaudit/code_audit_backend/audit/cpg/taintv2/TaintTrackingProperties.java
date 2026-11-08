package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import lombok.Data;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 污点追踪引擎配置。
 *
 * <p>历史配置项 {@code audit.taint-tracking.version}（v1/v2 切换）已在引擎整合后移除：
 * V2 为唯一引擎。仅保留并行度配置。</p>
 */
@Slf4j
@Data
@Component
@ConfigurationProperties(prefix = "audit.taint-tracking")
public class TaintTrackingProperties {

    /** TODO-209/J1：容器键位跨跳投影（提取+重建）。默认 false 灰度。配置面三形态同键：
     * Spring 绑定（本类，kebab 平级 audit.taint-tracking.container-hop-enabled）/
     * 系统属性直读（CPGFlowService 无 Spring 上下文的路径）——两者键保持一致。 */
    private boolean containerHopEnabled = false;

    public boolean isContainerHopEnabled() {
        return containerHopEnabled
                || Boolean.getBoolean("audit.taint-tracking.container-hop-enabled");
    }

    public void setContainerHopEnabled(boolean containerHopEnabled) {
        this.containerHopEnabled = containerHopEnabled;
    }

    /** TODO-210/J2（D14）字段槽跨跳投影。默认 false 灰度；键 audit.taint-tracking.field-hop-enabled
     *  （Spring kebab 平级绑定与系统属性直读同键，J1 同款三形态一致）。 */
    private boolean fieldHopEnabled = false;

    public boolean isFieldHopEnabled() {
        return fieldHopEnabled
                || Boolean.getBoolean("audit.taint-tracking.field-hop-enabled");
    }

    public void setFieldHopEnabled(boolean fieldHopEnabled) {
        this.fieldHopEnabled = fieldHopEnabled;
    }

    /** 并行追踪的调用链数上限（0/1=串行）；TODO-137 起语义升级为自适应并行度的硬顶 */
    private int parallelism = 4;

    /** TODO-137 §6.4：并行度自适应总开关；false = 固定 resolvedParallelism() 现状行为 */
    private boolean parseAdaptiveEnabled = true;

    /** TODO-137 §6.1 数量档：每线程最少待解析项数（项太少时高并发是纯亏） */
    private int parseMinItemsPerThread = 4;

    /** TODO-137 §6.2：在飞源码字符预算（chunk 化准入，默认 128MB） */
    private long parseInflightCharsBudget = 128L * 1024L * 1024L;

    /** TODO-137 S2：派发前并行预热开关（TODO-148 提速批次起默认开——幂等，未热类由链内加载兜底，失败不阻断） */
    private boolean parsePrefetchEnabled = true;

    /** TODO-137 S2：预热单批超时秒数；超时中止剩余批次，未热类由链内加载兜底 */
    private long parsePrefetchBatchTimeoutSeconds = 120;

    /** TODO-137 S2：预热累计源码字符预算（只约束"提前集中驻留"的增量，链内兜底不受限） */
    private long parsePrefetchMaxSourceChars = 512L * 1024L * 1024L;

    /**
     * P1/TODO-147：假链剪枝开关（默认开）。末跳方法体级保守门——末跳调用者以
     * 「全部形参视为污点」做单方法数据流验证，Sink 危险参数槽位仍不可达才剪
     * （解析失败/绑定不完整/被净化一律保留走全链验证，绝不因不确定而剪）。
     * 公共 Sink 反向枚举的假链风暴（1000 条截断、UnknownClass 洪流）由此前置裁掉。
     */
    private boolean fakeChainPruningEnabled = true;

    /** P1/TODO-147：剪枝门单次扫描去重后的末跳方法预算（防极端项目的解析开销失控；超出后仅保留已判定） */
    private int fakeChainPruningMethodBudget = 4000;

    /**
     * TODO-194：私有方法可达性证明开关（默认开）。引擎收尾时对
     * CANDIDATE/INCONCLUSIVE + ASSUMED_SOURCE_ALL_PARAMS 的链路根方法做四事实证明
     * （private + 类内零调用点 + 图上零跨类入边 + 零反射边），成立则终局 NOT_REACHABLE
     * （evidence-only，不进 AI 审计）。任一事实失败/未知即不证明，行为不变。
     */
    private boolean reachabilityProverEnabled = true;

    /** L4：压低日志只打一次，避免每条链重复输出。 */
    private volatile boolean clampLogged;

    public int resolvedParallelism() {
        int configured = parallelism > 0 ? parallelism : 1;
        int cores = Runtime.getRuntime().availableProcessors();
        int cap = Math.max(cores / 2, 1);
        int resolved = Math.max(1, Math.min(configured, cap));
        // L4 修复：配置被 cores/2 静默压低时打 info 日志，配置与行为可对照
        if (resolved != configured && !clampLogged) {
            clampLogged = true;
            log.info("污点追踪并行度被 CPU 上限压低：configured={} cores={} cap={} resolved={}",
                    configured, cores, cap, resolved);
        }
        return resolved;
    }
}
