package com.codeaudit.code_audit_backend.audit.ai;

import lombok.extern.slf4j.Slf4j;

import java.util.List;

/**
 * 制品配置清单段（TODO-227 / W2，INV-P7）——巡检、深审与命中缺陷三条提示词共用。
 *
 * <p>G16（2026-11-06 残行总结 §2.4）起命中缺陷轨道已注入：模型证词反复出现「yml/properties
 * 开关未知、配置态未知」。附配置清单（可点名补码取全文）；清单为空时明示「制品内无配置文件」
 * （排除性证据：配置态不在制品内，不可凭猜测）。巡检轨道此前没有这一段，且归档检索不扫
 * 配置条目，Agent 查不到制品内配置的实际取值。</p>
 */
@Slf4j
public final class ArtifactConfigSections {

    /** 清单最多列出的配置文件数（超出部分模型可经 discover_source 分页检索）。 */
    private static final int MAX_LISTED = 8;

    private ArtifactConfigSections() {
    }

    /** 在提示词末尾附配置清单段；归档不可用或读取失败时提示词原样返回。 */
    public static String append(String prompt, ProjectArchiveSession session) {
        try {
            if (session == null || !session.isZipReady()) {
                return prompt;
            }
            return prompt + build(session);
        } catch (Exception e) {
            log.debug("配置清单注入失败（不影响审计）：{}", e.getMessage());
            return prompt;
        }
    }

    /** 配置清单段（含首尾空行与标签）；读取失败抛出由调用方决定是否降级。 */
    public static String build(ProjectArchiveSession session) {
        List<String> configs = session.listConfigEntryPaths(MAX_LISTED);
        StringBuilder sb = new StringBuilder("\n\n<artifact_config_files>\n");
        if (configs.isEmpty()) {
            sb.append("已检索全部制品条目：制品内无配置文件（yml / yaml / properties / pom.xml / web.xml）——")
                    .append("配置态（开关/密钥/鉴权规则）不在制品内，不可作为判定依据，")
                    .append("如需部署态结论请明示「依赖部署配置，需人工确认」而非悬置。\n");
        } else {
            sb.append("制品内配置文件（判定配置态时请按下列路径点名补码获取全文，不要凭猜测）：\n");
            for (String config : configs) {
                sb.append("- ").append(config).append('\n');
            }
        }
        sb.append("</artifact_config_files>");
        return sb.toString();
    }
}
