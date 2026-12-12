# Java 引擎 worker（java-analysis-worker / java-scan-cli）重命名混淆规则
# 策略：纯重命名（不裁剪不优化）；包名保留（Spring 组件扫描按包递归）；
#       HTTP 契约面（DTO/控制器/配置属性）保留；其余内部实现全部改名。
-dontshrink
-dontoptimize
-dontusemixedcaseclassnames
-keeppackagenames com.codeaudit.javaanalysisworker.**
-keepattributes Signature,InnerClasses,EnclosingMethod,Exceptions,MethodParameters,*Annotation*
-adaptclassstrings com.codeaudit.javaanalysisworker.**

# 启动类（MANIFEST Start-Class 按名实例化，不可改名）
-keep class com.codeaudit.javaanalysisworker.JavaAnalysisWorkerApplication { *; }

# Spring bean 类名保留：默认 bean 名 = 短类名首字母小写，混淆后跨包重名会
# ConflictingBeanDefinitionException。仅保类名——方法/字段仍混淆（IP 主要载体）。
-keepnames @org.springframework.stereotype.Component class *
-keepnames @org.springframework.stereotype.Service class *
-keepnames @org.springframework.stereotype.Repository class *
-keepnames @org.springframework.context.annotation.Configuration class *
-keepnames @org.springframework.web.bind.annotation.RestController class *

# HTTP 契约面：DTO（Jackson getter/字段即 JSON 契约）与控制器（Spring MVC 参数绑定）
-keep class com.codeaudit.javaanalysisworker.dto.** { *; }
-keep class com.codeaudit.javaanalysisworker.controller.** { *; }
-keep class com.codeaudit.javaanalysisworker.config.** { *; }
-keep class com.codeaudit.javaanalysisworker.inspect.InspectAstRequest { *; }
-keep class com.codeaudit.javaanalysisworker.inspect.InspectAstResponse { *; }
-keep class com.codeaudit.javaanalysisworker.inspect.InspectCpgResponse { *; }
-keep @org.springframework.boot.context.properties.ConfigurationProperties class * { *; }

# 异常类名保留（运维排障可读；完整映射另存 <jar>.mapping）
-keep class * extends java.lang.Throwable { *; }
