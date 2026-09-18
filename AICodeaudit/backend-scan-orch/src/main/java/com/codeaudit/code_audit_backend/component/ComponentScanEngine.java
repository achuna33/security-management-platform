package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.analysis.node.NodeLockfileHandoffService;
import com.codeaudit.code_audit_backend.analysis.node.NodeLockfileMapper;
import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.service.ComponentRiskService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class ComponentScanEngine {

    private final DependencyExtractor dependencyExtractor;
    private final ComponentRiskService componentRiskService;
    private final ComponentPersistenceService componentPersistenceService;
    private final ComponentScanIntelHelper componentScanIntelHelper;
    private final ComponentReachabilityService componentReachabilityService;
    private final ComponentVulnerabilityAiBridgeService componentVulnerabilityAiBridgeService;
    private final ScaRuntimeConfig scaRuntimeConfig;
    private final ProjectConfigRepository projectConfigRepository;
    private final NodeLockfileHandoffService nodeLockfileHandoffService;

    public ComponentScanResult scan(ScanExecutionContext ctx, Path artifactPath) {
        ComponentScanIntelHelper.IntelProbe intelProbe = componentScanIntelHelper.probe();
        if (!scaRuntimeConfig.isScanEnabled()) {
            return enrich(ComponentScanResult.skipped("组件扫描已关闭"), intelProbe);
        }
        if (!isComponentVulnerabilityScanEnabled(ctx)) {
            return enrich(ComponentScanResult.skipped("项目配置未开启扫描组件漏洞"), intelProbe);
        }
        ScanProgressReporter reporter = ctx.getProgressReporter();
        if (reporter != null) {
            reporter.update(81, ScanStage.COMPONENT_SCAN, "提取项目依赖...");
        }

        List<String> warnings = new ArrayList<String>(intelProbe.getWarnings());
        DependencyExtractionResult extraction;
        try {
            throwIfInterrupted();
            extraction = dependencyExtractor.extract(artifactPath);
            throwIfInterrupted();
            warnings.addAll(extraction.getWarnings());
        } catch (Exception ex) {
            log.warn("Component extraction failed taskId={}: {}", ctx.getTaskId(), ex.getMessage());
            if (scaRuntimeConfig.isFailSoft()) {
                return enrich(ComponentScanResult.failed("依赖提取失败: " + ex.getMessage()), intelProbe);
            }
            throw new IllegalStateException("依赖提取失败: " + ex.getMessage(), ex);
        }

        List<ResolvedDependency> dependencies = filterDependencies(NodeLockfileMapper.mergeNpm(
                extraction.getDependencies(),
                nodeLockfileHandoffService.take(ctx.getTaskId())));
        if (dependencies.isEmpty()) {
            return enrich(ComponentScanResult.skipped("未识别到可扫描的组件依赖"), intelProbe);
        }

        if (reporter != null) {
            reporter.update(85, ScanStage.COMPONENT_SCAN, "匹配组件漏洞...");
        }

        Map<ResolvedDependency, List<ComponentRiskFindingDTO>> findingsByDep =
                new LinkedHashMap<ResolvedDependency, List<ComponentRiskFindingDTO>>();
        for (ResolvedDependency dep : dependencies) {
            throwIfInterrupted();
            if (scaRuntimeConfig.isRequireResolvedVersion()
                    && (!dep.isVersionResolved() || !StringUtils.hasText(dep.getVersion()))) {
                warnings.add("跳过无版本组件: " + dep.getPackageName());
                findingsByDep.put(dep, Collections.<ComponentRiskFindingDTO>emptyList());
                continue;
            }
            if (!StringUtils.hasText(dep.getVersion())) {
                warnings.add("跳过无版本组件: " + dep.getPackageName());
                findingsByDep.put(dep, Collections.<ComponentRiskFindingDTO>emptyList());
                continue;
            }
            try {
                List<ComponentRiskFindingDTO> findings = componentRiskService.lookupPackageVulnerabilities(
                        dep.getEcosystem(), dep.getPackageName(), dep.getVersion(), warnings);
                findingsByDep.put(dep, findings != null ? findings : Collections.<ComponentRiskFindingDTO>emptyList());
            } catch (Exception ex) {
                log.warn("Component vuln lookup failed for {}: {}", dep.getPackageName(), ex.getMessage());
                warnings.add("组件 " + dep.getPackageName() + " 漏洞查询失败");
                findingsByDep.put(dep, Collections.<ComponentRiskFindingDTO>emptyList());
            }
        }

        if (reporter != null) {
            reporter.update(92, ScanStage.COMPONENT_SCAN, "写入组件扫描结果...");
        }
        throwIfInterrupted();

        try {
            ComponentScanResult persisted = componentPersistenceService.persistScan(
                    ctx.getProjectId(), ctx.getTaskId(), dependencies, findingsByDep, warnings);
            if (componentReachabilityService.isEnabled() && !ctx.isSkipCallGraph()) {
                try {
                    componentReachabilityService.annotateTask(ctx.getProjectId(), ctx.getTaskId());
                } catch (Exception reachEx) {
                    log.warn("Component reachability annotation failed taskId={}: {}",
                            ctx.getTaskId(), reachEx.getMessage());
                }
            }
            if (componentVulnerabilityAiBridgeService.isEnabled()) {
                try {
                    componentVulnerabilityAiBridgeService.syncTaskToAiQueue(ctx.getProjectId(), ctx.getTaskId());
                } catch (Exception syncEx) {
                    log.warn("Component AI queue sync failed taskId={}: {}", ctx.getTaskId(), syncEx.getMessage());
                }
            }
            return enrich(persisted, intelProbe);
        } catch (Exception ex) {
            log.error("Component persist failed taskId={}: {}", ctx.getTaskId(), ex.getMessage(), ex);
            if (scaRuntimeConfig.isFailSoft()) {
                return enrich(ComponentScanResult.failed("组件结果落库失败: " + ex.getMessage()), intelProbe);
            }
            throw ex;
        }
    }

    private static void throwIfInterrupted() {
        if (Thread.currentThread().isInterrupted()) {
            throw new IllegalStateException("SCA 阶段已被中断");
        }
    }

    private boolean isComponentVulnerabilityScanEnabled(ScanExecutionContext ctx) {
        if (ctx == null) {
            return false;
        }
        ScanOptions scanOptions = ctx.getScanOptions();
        if (scanOptions != null && scanOptions.getScanComponentVulnerabilities() != null) {
            return Boolean.TRUE.equals(scanOptions.getScanComponentVulnerabilities());
        }
        Long projectId = ctx.getProjectId();
        if (projectId == null) {
            return false;
        }
        ProjectConfig projectConfig = projectConfigRepository.findByProjectId(projectId);
        return projectConfig != null && Boolean.TRUE.equals(projectConfig.getScanComponentVulnerabilities());
    }

    private ComponentScanResult enrich(ComponentScanResult base, ComponentScanIntelHelper.IntelProbe intelProbe) {
        List<String> mergedWarnings = new ArrayList<String>();
        if (intelProbe.getWarnings() != null) {
            mergedWarnings.addAll(intelProbe.getWarnings());
        }
        if (base.getWarnings() != null) {
            for (String warning : base.getWarnings()) {
                if (!mergedWarnings.contains(warning)) {
                    mergedWarnings.add(warning);
                }
            }
        }
        return base.toBuilder()
                .warnings(mergedWarnings)
                .intelSnapshot(intelProbe.getSnapshot())
                .build();
    }

    private List<ResolvedDependency> filterDependencies(List<ResolvedDependency> input) {
        if (input == null || input.isEmpty()) {
            return Collections.emptyList();
        }
        if (scaRuntimeConfig.isIncludeTestScope()) {
            return input;
        }
        List<ResolvedDependency> filtered = new ArrayList<ResolvedDependency>();
        for (ResolvedDependency dep : input) {
            if (dep.getScope() != null && "test".equalsIgnoreCase(dep.getScope())) {
                continue;
            }
            if (dep.getScope() != null && "import".equalsIgnoreCase(dep.getScope())) {
                continue;
            }
            filtered.add(dep);
        }
        return filtered;
    }
}
