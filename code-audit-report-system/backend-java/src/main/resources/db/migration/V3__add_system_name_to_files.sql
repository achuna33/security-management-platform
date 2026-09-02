-- 为 files 表添加 system_name 字段，用于个人文件夹按系统名称分组
ALTER TABLE files ADD COLUMN system_name VARCHAR(255) NULL;
