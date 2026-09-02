ALTER TABLE host_assets
    DROP INDEX uk_host_assets_main_ip;

ALTER TABLE host_assets
    ADD UNIQUE KEY uk_host_assets_main_ip_sub_system_name (main_ip, sub_system_name);
