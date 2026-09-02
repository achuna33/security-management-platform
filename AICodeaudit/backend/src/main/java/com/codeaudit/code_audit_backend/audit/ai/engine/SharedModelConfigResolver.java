package com.codeaudit.code_audit_backend.audit.ai.engine;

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
 *       snapshot.provider 非空时做 providerId + endpoint 绑定校验（§7.1）；</li>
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

    private SharedModelConfig resolveShared(String snapshotModel, String snapshotProvider, String snapshotBinding) {
        SharedModelConfig shared = store.readShared();
        if (shared.getProtocol() == null) {
            String alias = StringUtils.hasText(shared.getProviderAlias()) ? shared.getProviderAlias() : "未知";
            return SharedModelConfig.fail(SharedModelConfig.CODE_SHARED_PROVIDER_UNSUPPORTED,
                    "该 Provider（" + alias + "）暂不支持 SKILL 直连，请在 设置→AI 模型配置 改用"
                            + " openai_api_compatible/tongyi/zhipuai/anthropic，或在技能检测引擎页改用独立配置");
        }
        if (!StringUtils.hasText(shared.getEndpoint())) {
            return SharedModelConfig.fail(SharedModelConfig.CODE_SHARED_ENDPOINT_MISSING,
                    "SKILL 模式（共享配置）缺少 Provider 端点：请到 设置→AI 模型配置 填写模型服务端点并保存，"
                            + "或在 技能检测引擎 页改用独立配置");
        }
        if (shared.isApiKeyConfigured() && !StringUtils.hasText(shared.getApiKey())) {
            return SharedModelConfig.fail(SharedModelConfig.CODE_SHARED_KEY_DECRYPT_FAILED,
                    "共享模型凭据已失效（可能加密密钥已轮换），请到 设置→AI 模型配置 重新保存 API Key");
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
            return SharedModelConfig.fail(SharedModelConfig.CODE_ENGINE_MODEL_UNRESOLVED,
                    "SKILL 模式（共享配置）未配置模型：请到 设置→AI 模型配置 选择审计模型并保存，"
                            + "或在审计页选择模型后重试");
        }

        // §7.1 Provider 绑定校验：providerId + endpoint（仅比较协议不足以证明同一 Provider/网关）
        String providerCheck = "SKIPPED";
        if (StringUtils.hasText(snapshotProvider)) {
            SharedModelConfigStore.ProviderMatch snapshotMatch =
                    SharedModelConfigStore.matchWithEndpoint(snapshotProvider, shared.getEndpoint());
            if (snapshotMatch == null || !StringUtils.hasText(shared.getProviderId())) {
                return SharedModelConfig.fail(
                        SharedModelConfig.CODE_SHARED_MODEL_PROVIDER_UNRESOLVED,
                        "无法确认批次所选模型与共享 Provider 的绑定关系：请选择同 Provider、同端点下的模型，"
                                + "或在技能检测引擎改用本页独立配置");
            }
            if (!snapshotMatch.providerId.equals(shared.getProviderId())) {
                return SharedModelConfig.fail(SharedModelConfig.CODE_SNAPSHOT_PROVIDER_MISMATCH,
                        "批次所选 Provider（" + snapshotProvider.trim() + "）与共享配置（" + shared.getProviderId()
                                + "）不一致：请选择同 Provider、同端点下的模型，或改用独立配置");
            }
            if (StringUtils.hasText(snapshotBinding)
                    && !snapshotBinding.trim().equals(shared.getProviderBinding())) {
                return SharedModelConfig.fail(SharedModelConfig.CODE_SNAPSHOT_PROVIDER_MISMATCH,
                        "批次所选模型的 Provider/端点绑定与共享配置不一致（端点可能已变更）："
                                + "请重新选择模型，或到 设置→AI 模型配置 重新保存后重试");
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
        if (!configService.isSkillEngineReady(config)) {
            return SharedModelConfig.fail(SharedModelConfig.CODE_DEDICATED_CONFIG_INCOMPLETE,
                    "SKILL 模式（独立配置）未配置完整：请到 设置→技能检测引擎 填写端点与模型");
        }
        SharedModelConfig view = new SharedModelConfig();
        view.setOk(true);
        view.setSource(SharedModelConfig.SOURCE_DEDICATED);
        view.setProviderId("dedicated");
        view.setProtocol(LlmProtocol.parse(config.getSkillProtocol(), LlmProtocol.OPENAI_COMPATIBLE));
        view.setEndpoint(config.getSkillEndpoint());
        String apiKey = configService.decryptApiKey(config);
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
}
