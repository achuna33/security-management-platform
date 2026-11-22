package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.model.AuthorizationPolicyPackEntity;
import com.codeaudit.code_audit_backend.repository.AuthorizationPolicyPackRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 授权政策包摄入与消费（authorization-policy-pack/1，方案 §5.4）。
 *
 * 权限与审计：上传/更新走维护者权限（控制器 @PreAuthorize），每次变更插入新行、停用旧行，
 * 历史行保留 who/when/digest，即不可变审计日志。
 * TEST 隔离：environment=TEST 的包仅在显式允许评测模式时生效；生产运行忽略并留痕。
 * 无政策包时消费方只能 UNRESOLVED，不得自造政策前提。
 */
@Service
@RequiredArgsConstructor
public class AuthorizationPolicyPackService {
    public static final String VERSION = "authorization-policy-pack-service/2";

    private final AuthorizationPolicyPackRepository packs;
    private final ObjectMapper mapper;

    /** 当前生效政策包；allowTest=false 时 TEST 包返回 null（隔离）。包缺失或校验失败均返回 null。 */
    public AuthorizationPolicyPack activePack(Long projectId, boolean allowTest) {
        AuthorizationPolicyPackEntity entity = packs
                .findFirstByProjectIdAndActiveTrueOrderByIdDesc(projectId).orElse(null);
        if (entity == null) return null;
        try {
            AuthorizationPolicyPack pack = mapper.readValue(entity.getPackJson(), AuthorizationPolicyPack.class);
            pack.validate();
            if (!pack.digest().equals(entity.getPackDigest())) return null;
            if ("TEST".equals(pack.getEnvironment()) && !allowTest) return null;
            return pack;
        } catch (Exception invalid) {
            return null;
        }
    }

    /** 当前生效政策包摘要（进入 AuditRunContext.authorizationContextDigest）；无则 null。 */
    public String activePackDigest(Long projectId, boolean allowTest) {
        AuthorizationPolicyPack pack = activePack(projectId, allowTest);
        return pack == null ? null : pack.digest();
    }

    public AuthorizationPolicyPack requireCurrent(AuditRunContext context) {
        if (context == null || context.getProjectId() == null) {
            throw new IllegalArgumentException("AUTHORIZATION_CONTEXT_REQUIRED");
        }
        AuthorizationPolicyPack pack = activePack(context.getProjectId(), false);
        String actualDigest = pack == null ? null : pack.digest();
        if (!java.util.Objects.equals(context.getAuthorizationContextDigest(), actualDigest)) {
            throw new IllegalArgumentException("AUTHORIZATION_POLICY_CHANGED_NEW_RUN_REQUIRED");
        }
        return pack;
    }

    /** 上传/替换政策包：校验通过后停用旧包、插入新行。返回摘要信息。 */
    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> upload(Long projectId, String packJson, String operator) {
        if (projectId == null || packJson == null || packJson.trim().isEmpty()
                || packJson.length() > 1024 * 1024) {
            throw new IllegalArgumentException("INVALID_POLICY_PACK_INPUT");
        }
        AuthorizationPolicyPack pack;
        try {
            pack = mapper.readValue(packJson, AuthorizationPolicyPack.class);
        } catch (Exception invalid) {
            throw new IllegalArgumentException("POLICY_PACK_JSON_INVALID", invalid);
        }
        pack.validate();
        String digest = pack.digest();
        for (AuthorizationPolicyPackEntity previous : packs.findByProjectIdOrderByIdDesc(projectId)) {
            if (Boolean.TRUE.equals(previous.getActive())) {
                previous.setActive(false);
                packs.save(previous);
            }
        }
        AuthorizationPolicyPackEntity entity = new AuthorizationPolicyPackEntity();
        entity.setProjectId(projectId);
        entity.setPolicyId(pack.getPolicyId());
        entity.setPolicyVersion(pack.getPolicyVersion());
        entity.setEnvironment(pack.getEnvironment());
        entity.setApprover(pack.getApprover());
        entity.setApprovedAt(pack.getApprovedAt());
        entity.setPackJson(packJson);
        entity.setPackDigest(digest);
        entity.setActive(true);
        entity.setCreatedBy(operator == null || operator.trim().isEmpty() ? "UNRESOLVED" : operator);
        entity.setCreatedAt(LocalDateTime.now());
        packs.saveAndFlush(entity);
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("policyId", pack.getPolicyId());
        result.put("policyVersion", pack.getPolicyVersion());
        result.put("environment", pack.getEnvironment());
        result.put("approver", pack.getApprover());
        result.put("packDigest", digest);
        result.put("statementCount", pack.getStatements() == null ? 0 : pack.getStatements().size());
        return result;
    }

    /** 项目政策包历史（审计日志视图）。 */
    public List<Map<String, Object>> history(Long projectId) {
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        for (AuthorizationPolicyPackEntity entity : packs.findByProjectIdOrderByIdDesc(projectId)) {
            Map<String, Object> row = new LinkedHashMap<String, Object>();
            row.put("id", entity.getId());
            row.put("policyId", entity.getPolicyId());
            row.put("policyVersion", entity.getPolicyVersion());
            row.put("environment", entity.getEnvironment());
            row.put("approver", entity.getApprover());
            row.put("approvedAt", entity.getApprovedAt());
            row.put("packDigest", entity.getPackDigest());
            row.put("active", entity.getActive());
            row.put("createdBy", entity.getCreatedBy());
            row.put("createdAt", entity.getCreatedAt() == null ? null : entity.getCreatedAt().toString());
            result.add(row);
        }
        return result;
    }

    /** 进入运行 policyDigest 指纹的服务端指纹。 */
    public String executionFingerprint() {
        return VERSION + ":" + AuthorizationPolicyPack.VERSION;
    }
}
