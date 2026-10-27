package com.codeaudit.code_audit_backend.scan.config;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 配置文件声明的框架入口注册表（TODO-176/177）。
 *
 * <p>web.xml（servlet/filter/listener）与 struts.xml（action）解析结果的进程内合并视图。
 * 用途：框架识别提示（{@link #frameworks()}）、按类查询配置声明的入口方法与路由
 * （{@link #entriesForClass(String)}），供入口分类辅助与 finding 证据透出。</p>
 *
 * <p>不可变；实例按扫描任务构建（解析制品内的配置文件），跨任务不复用。</p>
 */
public final class FrameworkConfigEntryRegistry {

    /** 配置声明的入口种类。 */
    public enum EntryKind {
        SERVLET("servlet"), FILTER("filter"), LISTENER("listener"), ACTION("struts2"),
        /** 老 Spring MVC XML 配置式控制器（*-servlet.xml / applicationContext*.xml 的 handler bean 与 SimpleUrlHandlerMapping）。 */
        SPRING_XML("spring-xml"),
        /** Dubbo XML 声明式服务（<dubbo:service> 的实现 bean）。 */
        DUBBO_SERVICE("dubbo-xml");

        private final String framework;

        EntryKind(String framework) {
            this.framework = framework;
        }

        public String framework() {
            return framework;
        }
    }

    /** 单条配置入口：类 + 可选方法 + 可选路由。 */
    public static final class ConfigEntry {
        private final EntryKind kind;
        private final String className;
        private final String methodName;
        private final String route;

        public ConfigEntry(EntryKind kind, String className, String methodName, String route) {
            this.kind = kind;
            this.className = className == null ? "" : className.trim();
            this.methodName = methodName == null || methodName.trim().isEmpty()
                    ? null : methodName.trim();
            this.route = route == null || route.trim().isEmpty() ? null : route.trim();
        }

        public EntryKind getKind() {
            return kind;
        }

        public String getClassName() {
            return className;
        }

        /** 配置声明的入口方法；servlet/filter/listener 与缺省 method 的 action 为 null（缺省 execute 由调用方解释）。 */
        public String getMethodName() {
            return methodName;
        }

        /** URL 路由（web.xml urlPattern 或 struts namespace/action 拼接）；未声明为 null。 */
        public String getRoute() {
            return route;
        }

        @Override
        public String toString() {
            return kind + ":" + className
                    + (methodName != null ? "." + methodName + "()" : "")
                    + (route != null ? "->" + route : "");
        }
    }

    private final List<ConfigEntry> entries;
    private final Map<String, List<ConfigEntry>> byClass;

    private FrameworkConfigEntryRegistry(List<ConfigEntry> entries, Map<String, List<ConfigEntry>> byClass) {
        this.entries = Collections.unmodifiableList(new ArrayList<ConfigEntry>(entries));
        this.byClass = byClass;
    }

    public static FrameworkConfigEntryRegistry empty() {
        return new FrameworkConfigEntryRegistry(
                Collections.<ConfigEntry>emptyList(),
                Collections.<String, List<ConfigEntry>>emptyMap());
    }

    public static Builder builder() {
        return new Builder();
    }

    public List<ConfigEntry> getEntries() {
        return entries;
    }

    public int size() {
        return entries.size();
    }

    public boolean isEmpty() {
        return entries.isEmpty();
    }

    /** 出现在配置中的框架集合（servlet / struts2）。 */
    public Set<String> frameworks() {
        Set<String> frameworks = new LinkedHashSet<String>();
        for (ConfigEntry entry : entries) {
            if (entry.kind != null) {
                frameworks.add(entry.kind.framework());
            }
        }
        return frameworks;
    }

    /**
     * 按类名查询配置入口：FQN 与简单名均可（简单名兜底覆盖源码包路径与配置 FQN 不一致的场景）。
     */
    public List<ConfigEntry> entriesForClass(String className) {
        if (className == null || className.trim().isEmpty()) {
            return Collections.emptyList();
        }
        String trimmed = className.trim();
        List<ConfigEntry> exact = byClass.get(trimmed);
        if (exact != null && !exact.isEmpty()) {
            return exact;
        }
        int dot = trimmed.lastIndexOf('.');
        if (dot < 0 || dot + 1 >= trimmed.length()) {
            return Collections.emptyList();
        }
        List<ConfigEntry> simple = byClass.get(trimmed.substring(dot + 1));
        return simple != null ? simple : Collections.<ConfigEntry>emptyList();
    }

    /** 该类是否被任一配置文件声明为入口。 */
    public boolean isRegisteredClass(String className) {
        return !entriesForClass(className).isEmpty();
    }

    /** 可变构建器（解析器产出后合并）。 */
    public static final class Builder {
        private final List<ConfigEntry> entries = new ArrayList<ConfigEntry>();
        private final Map<String, List<ConfigEntry>> byClass = new LinkedHashMap<String, List<ConfigEntry>>();

        public Builder add(ConfigEntry entry) {
            if (entry == null || entry.className.isEmpty()) {
                return this;
            }
            entries.add(entry);
            index(entry.className, entry);
            int dot = entry.className.lastIndexOf('.');
            if (dot >= 0 && dot + 1 < entry.className.length()) {
                index(entry.className.substring(dot + 1), entry);
            }
            return this;
        }

        public Builder addAll(Iterable<ConfigEntry> additions) {
            if (additions != null) {
                for (ConfigEntry entry : additions) {
                    add(entry);
                }
            }
            return this;
        }

        public int size() {
            return entries.size();
        }

        private void index(String key, ConfigEntry entry) {
            List<ConfigEntry> list = byClass.get(key);
            if (list == null) {
                list = new ArrayList<ConfigEntry>();
                byClass.put(key, list);
            }
            list.add(entry);
        }

        public FrameworkConfigEntryRegistry build() {
            Map<String, List<ConfigEntry>> frozen = new LinkedHashMap<String, List<ConfigEntry>>();
            for (Map.Entry<String, List<ConfigEntry>> e : byClass.entrySet()) {
                frozen.put(e.getKey(), Collections.unmodifiableList(new ArrayList<ConfigEntry>(e.getValue())));
            }
            return new FrameworkConfigEntryRegistry(entries, Collections.unmodifiableMap(frozen));
        }
    }
}
