# code-audit-backend.jar（平台主程序）混淆规则 —— 草案，尚未接入构建，须先通过远程验证
#
# backend 反射面远多于 worker（JPA 实体/Jackson DTO/MyBatis/Flyway/Spring 全家桶），
# 首版采取最保守策略：默认全部保留名称与成员，仅对两个纯算法引擎包开启改名。
# 注意：allowobfuscation 的包内若含 Spring bean 类，改名后可能触发跨包 bean 名冲突
# （worker.pro 的 keepnames 方案），接入前需逐包核对并在测试环境完整回归：
#   1. 后端启动无 BeanDefinitionStoreException
#   2. 登录/扫描/AI 审计/license 校验全通过
#   3. Flyway 启动迁移正常
#
# 启用方式（验证通过后）：
#   sh scripts/obfuscate-jar.sh backend/target/code-audit-backend-<ver>.jar \
#      <out>.jar scripts/proguard/backend.pro <JDK8 home>
-dontshrink
-dontoptimize
-dontusemixedcaseclassnames
-keeppackagenames com.codeaudit.**
-keepattributes Signature,InnerClasses,EnclosingMethod,Exceptions,MethodParameters,*Annotation*
-adaptclassstrings com.codeaudit.**

# 反射/契约面全保留（名称+成员）
-keep class com.codeaudit.** { *; }

# 纯算法引擎：允许改名（引用由 ProGuard 在同批处理中重写）
-keep,allowobfuscation class com.codeaudit.code_audit_backend.audit.cpg.taint.** { *; }
-keep,allowobfuscation class com.codeaudit.code_audit_backend.audit.cpg.taintv2.** { *; }
