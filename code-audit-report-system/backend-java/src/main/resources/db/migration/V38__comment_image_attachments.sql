ALTER TABLE files
    ADD COLUMN comment_id BIGINT NULL COMMENT '关联的漏洞评论日志 ID';

CREATE INDEX idx_files_comment_id ON files(comment_id);
