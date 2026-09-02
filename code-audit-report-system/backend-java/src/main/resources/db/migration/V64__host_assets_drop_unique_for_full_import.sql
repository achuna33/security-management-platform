-- Allow full host-asset import: one Excel row = one host_assets record.
-- Same IP may appear many times with different subsystems / empty subsystem / different names.
ALTER TABLE host_assets
    DROP INDEX uk_host_assets_main_ip_sub_system_name;

-- Keep non-unique indexes for vulnerability linking and search.
ALTER TABLE host_assets
    ADD INDEX idx_host_assets_main_ip (main_ip);

ALTER TABLE host_assets
    ADD INDEX idx_host_assets_main_ip_sub_system_name (main_ip, sub_system_name);
