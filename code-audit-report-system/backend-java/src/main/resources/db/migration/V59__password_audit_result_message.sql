-- 弱口令检测结果新增说明列（RSA 密文检测用于记录解密与字典匹配结果）
ALTER TABLE password_audit_results
    ADD COLUMN message VARCHAR(512) NULL COMMENT '检测命中说明' AFTER plaintext_masked;
