-- Remove role-to-business-line binding; user assignment only
DROP TABLE IF EXISTS role_business_lines;

-- Remove REVOKE overrides; only direct user assignments remain
DELETE FROM user_business_line_overrides WHERE override_type = 'REVOKE';
