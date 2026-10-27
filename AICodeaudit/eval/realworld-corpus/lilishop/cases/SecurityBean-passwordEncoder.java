// [realworld-corpus] 真实项目裁剪（上游 commit 818b7cca, :22-26 逐字）
// 项目: lilishop 4.3 | 原始路径: framework/src/main/java/cn/lili/common/security/SecurityBean.java:22-26 | 标注依据: §九非问题清单（密码存储 BCrypt, 未发现明文）——safe 对照
    @Bean
    public BCryptPasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

