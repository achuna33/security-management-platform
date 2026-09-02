ALTER TABLE users
    MODIFY COLUMN email VARCHAR(255) NULL COMMENT '邮箱',
    ADD COLUMN employee_no VARCHAR(64) NULL COMMENT '工号';

CREATE UNIQUE INDEX uk_users_employee_no ON users (employee_no);
