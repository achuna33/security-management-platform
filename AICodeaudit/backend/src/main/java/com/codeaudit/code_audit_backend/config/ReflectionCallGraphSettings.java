package com.codeaudit.code_audit_backend.config;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;

/**
 * 供非 Spring 管理的调用图生成器读取反射补边配置。
 */
@Component
public class ReflectionCallGraphSettings {

    private static final ReflectionCallGraphSettings FALLBACK = new ReflectionCallGraphSettings();

    static {
        FALLBACK.enabled = true;
        FALLBACK.maxTargetsPerSite = 12;
        FALLBACK.bytecodeRequireProjectClass = true;
        FALLBACK.bytecodeMethodNameWindow = 5;
        FALLBACK.dynamicMethodNameFallback = false;
    }

    private static volatile ReflectionCallGraphSettings instance = FALLBACK;

    private volatile boolean enabled = true;
    private volatile int maxTargetsPerSite = 12;
    private volatile boolean bytecodeRequireProjectClass = true;
    private volatile int bytecodeMethodNameWindow = 5;
    private volatile boolean dynamicMethodNameFallback = false;

    public ReflectionCallGraphSettings() {
    }

    @Autowired
    public ReflectionCallGraphSettings(ReflectionCallGraphProperties properties) {
        apply(properties);
    }

    @PostConstruct
    void register() {
        instance = this;
    }

    public void apply(ReflectionCallGraphProperties properties) {
        if (properties == null) {
            return;
        }
        this.enabled = properties.isEnabled();
        this.maxTargetsPerSite = Math.max(1, properties.getMaxTargetsPerSite());
        this.bytecodeRequireProjectClass = properties.isBytecodeRequireProjectClass();
        this.bytecodeMethodNameWindow = Math.max(2, properties.getBytecodeMethodNameWindow());
        this.dynamicMethodNameFallback = properties.isDynamicMethodNameFallback();
    }

    public static ReflectionCallGraphSettings current() {
        return instance;
    }

    /** 测试专用：临时覆盖全局配置 */
    public static void overrideInstance(ReflectionCallGraphSettings settings) {
        instance = settings != null ? settings : FALLBACK;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public int getMaxTargetsPerSite() {
        return maxTargetsPerSite;
    }

    public boolean isBytecodeRequireProjectClass() {
        return bytecodeRequireProjectClass;
    }

    public int getBytecodeMethodNameWindow() {
        return bytecodeMethodNameWindow;
    }

    public boolean isDynamicMethodNameFallback() {
        return dynamicMethodNameFallback;
    }
}
