-- 创建owasp_top10表
CREATE TABLE IF NOT EXISTS owasp_top10 (
    id INT AUTO_INCREMENT PRIMARY KEY COMMENT '主键ID',
    category VARCHAR(50) NOT NULL COMMENT '漏洞类型',
    severity VARCHAR(20) NOT NULL COMMENT '漏洞危害',
    name VARCHAR(100) NOT NULL UNIQUE COMMENT '漏洞名称',
    description TEXT COMMENT '漏洞描述',
    prevention_tips TEXT COMMENT '修复建议',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP COMMENT '更新时间'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='OWASP Top 10漏洞表';

-- 为常用查询字段添加索引
CREATE INDEX idx_owasp_top10_category ON owasp_top10(category);
CREATE INDEX idx_owasp_top10_severity ON owasp_top10(severity);
CREATE INDEX idx_owasp_top10_name ON owasp_top10(name);