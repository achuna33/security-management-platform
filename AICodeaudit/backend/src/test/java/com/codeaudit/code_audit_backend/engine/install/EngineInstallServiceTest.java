package com.codeaudit.code_audit_backend.engine.install;

import com.codeaudit.code_audit_backend.analysis.worker.CppWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.CsharpWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.NodeWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.PhpWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.PythonWorkerProperties;
import com.codeaudit.code_audit_backend.engine.EngineRegistryProperties;
import com.codeaudit.code_audit_backend.model.EngineInstallCommand;
import com.codeaudit.code_audit_backend.repository.EngineInstallCommandRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** 安装命令状态机：生成/过期/撤销/重试下载/上报/实例绑定。 */
class EngineInstallServiceTest {

    private EngineInstallCommandRepository repository;
    private EngineInstallProperties installProperties;
    private EngineRegistryProperties registryProperties;
    private MutableTestClock clock;
    private EngineInstallService service;

    @TempDir
    Path distDir;

    @BeforeEach
    void setUp() throws Exception {
        repository = mock(EngineInstallCommandRepository.class);
        when(repository.save(any(EngineInstallCommand.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        installProperties = new EngineInstallProperties();
        installProperties.setDistDir(distDir.toString());
        registryProperties = new EngineRegistryProperties();
        clock = new MutableTestClock(Instant.parse("2026-11-10T08:00:00Z"));
        EngineInstallSupport support = new EngineInstallSupport(
                new JavaDeepWorkerProperties(), new GoDeepWorkerProperties(), new PhpWorkerProperties(),
                new NodeWorkerProperties(), new CsharpWorkerProperties(), new PythonWorkerProperties(),
                new CppWorkerProperties(), "", false);
        service = new EngineInstallService(repository, installProperties, support,
                registryProperties, clock);
        writePackageIndex("PYTHON_SAST", "20261110-test");
    }

    private void writePackageIndex(String engineCode, String version) throws Exception {
        String json = "{\"packages\":[{\"engineCode\":\"" + engineCode
                + "\",\"version\":\"" + version + "\",\"file\":\"" + engineCode
                + "-" + version + ".tar.gz\",\"sha256\":\"abc\",\"sizeBytes\":100}]}";
        Files.write(distDir.resolve("index.json"), json.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void createGeneratesCommandWithToken() {
        MapResult captured = create("PYTHON_SAST");
        assertNotNull(captured.command.getToken());
        assertEquals(32, captured.command.getToken().length());
        assertEquals(EngineInstallCommand.STATUS_CREATED, captured.command.getStatus());
        assertNotNull(captured.command.getInstanceSecret());
        assertNotNull(captured.view);
        assertTrue(captured.view.containsKey("command"));
        String command = String.valueOf(captured.view.get("command"));
        assertTrue(command.contains("/internal/engine-install/" + captured.command.getToken()));
        assertTrue(command.endsWith("/bootstrap.sh | bash"));
    }

    /** CPP_SAST M0 接入闭环：安装命令下拉/心跳注册表按 SPECS 动态渲染——CPP 必须在册（:18091）。 */
    @Test
    void specsContainCppSastOnPort18091() {
        EngineInstallSupport.Spec cpp = EngineInstallSupport.spec("CPP_SAST");
        assertNotNull(cpp, "CPP_SAST 必须在可安装引擎 SPECS（前端安装命令下拉动态消费本表）");
        assertEquals("CPP_SAST", cpp.getEngineCode());
        assertEquals(18091, cpp.getDefaultPort());
        assertTrue(cpp.getRuntimeLabel().toLowerCase().contains("python"));
    }

    @Test
    void createRejectsEngineWithoutPackage() {
        assertThrows(EngineInstallService.InstallException.class,
                () -> service.create("JAVA_DEEP", "http://backend:8082", null, null, "admin"));
    }

    @Test
    void createRejectsNonWhitelistedEngine() {
        assertThrows(EngineInstallService.InstallException.class,
                () -> service.create("HYBRID", "http://backend:8082", null, null, "admin"));
    }

    @Test
    void resolveActiveRejectsExpiredAndLazilyExpires() {
        EngineInstallCommand command = create("PYTHON_SAST").command;
        clock.plusMinutes(61);
        when(repository.findByToken(command.getToken())).thenReturn(Optional.of(command));
        EngineInstallService.InstallException error = assertThrows(
                EngineInstallService.InstallException.class,
                () -> service.resolveActive(command.getToken()));
        assertEquals(409, error.getStatus());
        assertEquals(EngineInstallCommand.STATUS_EXPIRED, command.getStatus());
    }

    @Test
    void resolveActiveRejectsTerminalStates() {
        EngineInstallCommand command = create("PYTHON_SAST").command;
        command.setStatus(EngineInstallCommand.STATUS_SUCCEEDED);
        when(repository.findByToken(command.getToken())).thenReturn(Optional.of(command));
        assertEquals(409, assertThrows(EngineInstallService.InstallException.class,
                () -> service.resolveActive(command.getToken())).getStatus());
    }

    @Test
    void failedCommandAllowsRetryUntilSuccess() {
        EngineInstallCommand command = create("PYTHON_SAST").command;
        command.setStatus(EngineInstallCommand.STATUS_FAILED);
        when(repository.findByToken(command.getToken())).thenReturn(Optional.of(command));
        // FAILED 未过期：允许重新拉包重装
        assertEquals(command, service.resolveActive(command.getToken()));

        service.report(command, "success", "host-a", "172.21.0.9", 18090, true, "ok", null);
        assertEquals(EngineInstallCommand.STATUS_SUCCEEDED, command.getStatus());
        assertEquals("host-a:18090", command.getBoundInstanceKey());
        // 成功后终态：token 失效
        assertEquals(409, assertThrows(EngineInstallService.InstallException.class,
                () -> service.resolveActive(command.getToken())).getStatus());
    }

    @Test
    void reportStartedMovesToInstallingAndRecordsHost() {
        EngineInstallCommand command = create("PYTHON_SAST").command;
        service.report(command, "started", "host-b", "10.1.1.5", 18090, null, null, null);
        assertEquals(EngineInstallCommand.STATUS_INSTALLING, command.getStatus());
        assertEquals("host-b", command.getExecutedHostname());
        assertEquals("10.1.1.5", command.getExecutedIp());
        assertNotNull(command.getExecutedAt());
    }

    @Test
    void reportFailedKeepsMessageAndLog() {
        EngineInstallCommand command = create("PYTHON_SAST").command;
        service.report(command, "failed", "host-c", null, null, false,
                "healthz 超时", "line1\nline2");
        assertEquals(EngineInstallCommand.STATUS_FAILED, command.getStatus());
        assertTrue(command.getResultMessage().contains("healthz"));
        assertNotNull(command.getLogExcerpt());
    }

    @Test
    void bindInstanceMatchesHostnameAndPort() {
        EngineInstallCommand command = create("PYTHON_SAST").command;
        service.report(command, "success", "host-d", "10.2.2.2", 18091, true, "ok", null);
        List<EngineInstallCommand> succeeded = new ArrayList<EngineInstallCommand>();
        succeeded.add(command);
        when(repository.findTop5ByEngineCodeAndStatusOrderByCreatedAtDesc(
                "PYTHON_SAST", EngineInstallCommand.STATUS_SUCCEEDED)).thenReturn(succeeded);

        EngineInstallCommand bound = service.bindInstanceIfMatched(
                "PYTHON_SAST", "host-d:18091", "host-d", 18091);
        assertNotNull(bound);
        assertEquals("host-d:18091", bound.getBoundInstanceKey());
    }

    @Test
    void revokeTerminalCommandConflicts() {
        EngineInstallCommand command = create("PYTHON_SAST").command;
        command.setStatus(EngineInstallCommand.STATUS_REVOKED);
        when(repository.findById(command.getId())).thenReturn(Optional.of(command));
        assertEquals(409, assertThrows(EngineInstallService.InstallException.class,
                () -> service.revoke(command.getId())).getStatus());
    }

    @Test
    void configEnvFormatIsShellSafe() {
        EngineInstallCommand command = create("PYTHON_SAST").command;
        when(repository.findByToken(command.getToken())).thenReturn(Optional.of(command));
        String env = service.buildConfigEnv(service.buildConfig(command, "http://x:1"));
        assertTrue(env.contains("engineCode='PYTHON_SAST'"));
        assertTrue(env.contains("heartbeatServerUrl='http://backend:8082/internal/engine-heartbeat'"));
    }

    private MapResult create(String engineCode) {
        java.util.Map<String, Object> view = service.create(
                engineCode, "http://backend:8082", 60, null, "admin");
        ArgumentCaptor<EngineInstallCommand> captor =
                ArgumentCaptor.forClass(EngineInstallCommand.class);
        verify(repository).save(captor.capture());
        return new MapResult(captor.getValue(), view);
    }

    private static final class MapResult {
        final EngineInstallCommand command;
        final java.util.Map<String, Object> view;

        MapResult(EngineInstallCommand command, java.util.Map<String, Object> view) {
            this.command = command;
            this.view = view;
        }
    }

    static final class MutableTestClock extends Clock {
        private Instant now;

        MutableTestClock(Instant start) {
            this.now = start;
        }

        void plusMinutes(long minutes) {
            now = now.plusSeconds(minutes * 60L);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
