-- User account status: active / inactive
ALTER TABLE users
    ADD COLUMN status VARCHAR(32) NOT NULL DEFAULT 'active' COMMENT '用户状态 active=启用 inactive=禁用';

UPDATE users SET status = 'active'
WHERE status IS NULL OR TRIM(status) = '' OR status NOT IN ('active', 'inactive');
