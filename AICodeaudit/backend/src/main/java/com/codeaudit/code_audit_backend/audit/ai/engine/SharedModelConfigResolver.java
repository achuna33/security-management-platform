package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.common.error.ErrorCode;

import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * SKILL 模式模型解析器（设计文档 §7，每次调用时解析）：
 * <ul>
 *   <li>SHARED（默认）：凭据/协议/端点取共享中性键（§6.1/§6.2 已补齐分流）；
 *       模型名 ① 请求级快照 ② LLM_AUDIT_MODEL ③ DIFY_CUSTOM_MODEL_NAME ④ 快速失败；
 *       快照模型不属于共享底座时，先按注册表绑定反查其归属条目并整体切换端点/密钥
 *       （防止"deepseek 模型名打到智谱端点"类跨供应商 400），再 snapshot.provider 非空时
 *       做 providerId + endpoint 绑定校验（§7.1，对切换后的条目生效）；</li>
 *   <li>DEDICATED：完全取 skill_engine_config 独立档案，快照仅落库不参与解析（§7.2）。</li>
 * </ul>
 * 任何未配置/不可解析均快速失败并返回稳定 errorCode（§7.6），不静默降级、不静默用错模型。
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class SharedModelConfigResolver {

    private final SkillEngineConfigService configService;
    private final SharedModelConfigStore store;

    public SharedModelConfig resolve(String snapshotModel) {
        return resolve(snapshotModel, null, null);
    }

    /**
     * @param snapshotModel    请求级模型覆盖（审计页本次选择）
     * @param snapshotProvider 请求级 provider（可空；非空时做 §7.1 绑定校验）
     * @param snapshotBinding  请求级绑定指纹（可空；非空时与共享绑定比对）
     */
    public SharedModelConfig resolve(String snapshotModel, String snapshotProvider, String snapshotBinding) {
        SkillEngineConfig config = configService.get();
        boolean dedicated = SkillEngineConfigService.SOURCE_DEDICATED
                .equalsIgnoreCase(config.getSkillModelSource() == null ? "" : config.getSkillModelSource());
        if (dedicated) {
            return resolveDedicated(config);
        }
        return resolveShared(snapshotModel, snapshotProvider, snapshotBinding);
    }

    /** 显式选择配置来源；null 保持使用已保存来源，不读取另一来源的凭据。 */
    public SharedModelConfig resolveForSource(String source) {
        if (source == null) {
            return resolve(null);
        }
        if (SkillEngineConfigService.SOURCE_SHARED.equalsIgnoreCase(source.trim())) {
            return resolveShared(null, null, null);
        }
        if (SkillEngineConfigService.SOURCE_DEDICATED.equalsIgnoreCase(source.trim())) {
            return resolveDedicated(configService.get());
        }
        return SharedModelConfig.fail(ErrorCode.BAD_REQUEST, "skillModelSource 非法（SHARED/DEDICATED）");
    }

    /** 保存前测试：独立字段只覆盖独立档案；共享来源始终使用共享解析结果。 */
    public SharedModelConfig resolveForTest(String source, String protocol, String endpoint,
                                           String model, String apiKey) {
        SkillEngineConfig saved = configService.get();
        String effectiveSource = source != null ? source : saved.getSkillModelSource();
        if (effectiveSource == null) {
            effectiveSource = SkillEngineConfigService.SOURCE_SHARED;
        }
        if (SkillEngineConfigService.SOURCE_SHARED.equalsIgnoreCase(effectiveSource.trim())) {
            return resolveShared(null, null, null);
        }
        if (!SkillEngineConfigService.SOURCE_DEDICATED.equalsIgnoreCase(effectiveSource.trim())) {
            return SharedModelConfig.fail(ErrorCode.BAD_REQUEST, "skillModelSource 非法（SHARED/DEDICATED）");
        }

        // 不修改托管的配置实体，空 API Key 仅复用独立档案中的密文。
        SkillEngineConfig preview = new SkillEngineConfig();
        preview.setSkillModelSource(SkillEngineConfigService.SOURCE_DEDICATED);
        preview.setSkillProtocol(protocol != null ? protocol.trim() : saved.getSkillProtocol());
        preview.setSkillEndpoint(endpoint != null ? endpoint.trim() : saved.getSkillEndpoint());
        preview.setSkillModel(model != null ? model.trim() : saved.getSkillModel());
        preview.setSkillApiKeyEncrypted(saved.getSkillApiKeyEncrypted());
        String apiKeyOverride = StringUtils.hasText(apiKey) ? apiKey.trim() : null;
        if ("__CLEAR__".equals(apiKeyOverride)) {
            apiKeyOverride = "";
        }
        return resolveDedicated(preview, apiKeyOverride);
    }

    /**
     * 聊天（chat/stream-chat）用途解析：SHARED 来源下底座取 RAG_LLM 绑定的完整配置
     * （端点+密钥+模型），跨 Provider 生效——平台设置中 RAG 条目测试通过即可使用；
     * snapshotModel（项目级 RAG 覆盖）先按注册表反查归属条目（不属于底座时整体切换），
     * 再覆盖模型名。DEDICATED 与审计一致。
     */
    public SharedModelConfig resolveForChat(String snapshotModel, String snapshotProvider, String snapshotBinding) {
        SkillEngineConfig config = configService.get();
        boolean dedicated = SkillEngineConfigService.SOURCE_DEDICATED
                .equalsIgnoreCase(config.getSkillModelSource() == null ? "" : config.getSkillModelSource());
        if (dedicated) {
            return resolveDedicated(config);
        }
        return resolveSharedBase(store.readSharedForChat(), snapshotModel, snapshotProvider, snapshotBinding);
    }

    private SharedModelConfig resolveShared(String snapshotModel, String snapshotProvider, String snapshotBinding) {
        return resolveSharedBase(store.readSharedForSkill(), snapshotModel, snapshotProvider, snapshotBinding);
    }

    private SharedModelConfig resolveSharedBase(SharedModelConfig shared, String snapshotModel,
                                                String snapshotProvider, String snapshotBinding) {
        // 快照跨供应商保护：用户本次选择的模型名不属于共享底座时，切换到该模型在注册表绑定中
        // 归属的条目（端点+密钥+协议一起换，"按用户选择的来"）；未选模型保持底座原样（默认走
        // 设置里配置的模型）；模型名在任何绑定都找不到时维持"仅覆盖模型名"的既有行为。
        if (StringUtils.hasText(snapshotModel)
                && !snapshotModel.trim().equals(shared.getModel() == null ? "" : shared.getModel().trim())) {
            SharedModelConfig owner = store.findBindingByModelName(snapshotModel);
            if (owner != null && !sameEntry(owner, shared)) {
                log.info("SKILL 快照模型切换到所属条目：snapshot={}（底座 provider={}, model={} → "
                                + "条目 provider={}, model={}, 端点指纹={}）",
                        snapshotModel.trim(), shared.getProviderId(), shared.getModel(),
                        owner.getProviderId(), owner.getModel(), owner.getProviderBinding());
                shared = owner;
            }
        }
        if (shared.getProtocol() == null) {
            String alias = StringUtils.hasText(shared.getProviderAlias()) ? shared.getProviderAlias() : "未知";
            return SharedModelConfig.fail(ErrorCode.SHARED_PROVIDER_UNSUPPORTED,
                    "该 Provider（" + alias + "）暂不支持 SKILL 直连，请在 设置→模型与密钥 改用"
                            + " openai_api_compatible/deepseek/moonshot/tongyi/zhipuai/anthropic，或在技能检测引擎页改用独立配置");
        }
        if (!StringUtils.hasText(shared.getEndpoint())) {
            return SharedModelConfig.fail(ErrorCode.SHARED_ENDPOINT_MISSING,
                    "SKILL 模式（共享配置）缺少 Provider 端点：请到 设置→模型与密钥 填写模型服务端点并保存，"
                            + "或在 技能检测引擎 页改用独立配置");
        }
        if (shared.isApiKeyConfigured() && !StringUtils.hasText(shared.getApiKey())) {
            return SharedModelConfig.fail(ErrorCode.SHARED_KEY_DECRYPT_FAILED,
                    "共享模型凭据已失效（可能加密密钥已轮换），请到 设置→模型与密钥 重新保存 API Key");
        }

        String model = "";
        String modelSource = "";
        if (StringUtils.hasText(snapshotModel)) {
            model = snapshotModel.trim();
            modelSource = SharedModelConfig.MODEL_SOURCE_SNAPSHOT;
        } else if (StringUtils.hasText(shared.getModel())) {
            model = shared.getModel();
            modelSource = storeHasAuditModelKey() ? SharedModelConfig.MODEL_SOURCE_LLM_AUDIT_MODEL
                    : SharedModelConfig.MODEL_SOURCE_DIFY_CUSTOM;
        }
        if (!StringUtils.hasText(model)) {
            return SharedModelConfig.fail(ErrorCode.ENGINE_MODEL_UNRESOLVED,
                    "SKILL 模式（共享配置）未配置模型：请到 设置→模型与密钥 选择审计模型并保存，"
                            + "或在审计页选择模型后重试");
        }

        // §7.1 Provider 绑定校验：providerId + endpoint（仅比较协议不足以证明同一 Provider/网关）
        String providerCheck = "SKIPPED";
        if (StringUtils.hasText(snapshotProvider)) {
            SharedModelConfigStore.ProviderMatch snapshotMatch =
                    SharedModelConfigStore.matchWithEndpoint(snapshotProvider, shared.getEndpoint());
            if (snapshotMatch == null || !StringUtils.hasText(shared.getProviderId())) {
                return SharedModelConfig.fail(
                        ErrorCode.SHARED_MODEL_PROVIDER_UNRESOLVED,
                        "无法确认批次所选模型与共享 Provider 的绑定关系：请选择同 Provider、同端点下的模型，"
                                + "或在技能检测引擎改用本页独立配置");
            }
            if (!snapshotMatch.providerId.equals(shared.getProviderId())) {
                return SharedModelConfig.fail(ErrorCode.SNAPSHOT_PROVIDER_MISMATCH,
                        "批次所选 Provider（" + snapshotProvider.trim() + "）与共享配置（" + shared.getProviderId()
                                + "）不一致：请选择同 Provider、同端点下的模型，或改用独立配置");
            }
            if (StringUtils.hasText(snapshotBinding)
                    && !snapshotBinding.trim().equals(shared.getProviderBinding())) {
                return SharedModelConfig.fail(ErrorCode.SNAPSHOT_PROVIDER_MISMATCH,
                        "批次所选模型的 Provider/端点绑定与共享配置不一致（端点可能已变更）："
                                + "请重新选择模型，或到 设置→模型与密钥 重新保存后重试");
            }
            providerCheck = "OK";
        }

        shared.setOk(true);
        shared.setModel(model);
        shared.setModelNameSource(modelSource);
        shared.setProviderCheck(providerCheck);
        return shared;
    }

    private SharedModelConfig resolveDedicated(SkillEngineConfig config) {
        return resolveDedicated(config, null);
    }

    private SharedModelConfig resolveDedicated(SkillEngineConfig config, String apiKeyOverride) {
        if (!configService.isSkillEngineReady(config)) {
            return SharedModelConfig.fail(ErrorCode.DEDICATED_CONFIG_INCOMPLETE,
                    "SKILL 模式（独立配置）未配置完整：请到 设置→技能检测引擎 填写端点与模型");
        }
        LlmProtocol protocol = LlmProtocol.parse(config.getSkillProtocol(), null);
        if (protocol == null) {
            return SharedModelConfig.fail(ErrorCode.BAD_REQUEST, "独立配置 protocol 非法");
        }
        String apiKey = apiKeyOverride != null ? apiKeyOverride : configService.decryptApiKey(config);
        if (apiKeyOverride == null && StringUtils.hasText(config.getSkillApiKeyEncrypted())
                && !StringUtils.hasText(apiKey)) {
            return SharedModelConfig.fail(ErrorCode.DEDICATED_CONFIG_INCOMPLETE,
                    "独立模型凭据已失效，请重新填写 API Key 后测试或保存");
        }
        SharedModelConfig view = new SharedModelConfig();
        view.setOk(true);
        view.setSource(SharedModelConfig.SOURCE_DEDICATED);
        view.setProviderId("dedicated");
        view.setProtocol(protocol);
        view.setEndpoint(config.getSkillEndpoint());
        view.setApiKey(apiKey);
        view.setApiKeyConfigured(StringUtils.hasText(apiKey));
        view.setModel(config.getSkillModel());
        view.setModelNameSource(SharedModelConfig.MODEL_SOURCE_DEDICATED);
        view.setProviderBinding(SharedModelConfigStore.providerBinding("dedicated", config.getSkillEndpoint()));
        return view;
    }

    private boolean storeHasAuditModelKey() {
        return StringUtils.hasText(store.readAuditModel());
    }

    /** 两个共享视图是否指向同一 Provider 条目（绑定指纹优先，缺失时按 providerId+端点）。 */
    private static boolean sameEntry(SharedModelConfig a, SharedModelConfig b) {
        if (StringUtils.hasText(a.getProviderBinding()) && StringUtils.hasText(b.getProviderBinding())) {
            return a.getProviderBinding().equals(b.getProviderBinding());
        }
        return a.getEndpoint() != null && a.getEndpoint().equals(b.getEndpoint())
                && a.getProviderId() != null && a.getProviderId().equals(b.getProviderId());
    }
}
