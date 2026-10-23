<?php
// 漏洞：会话 Cookie 缺 HttpOnly/Secure/SameSite（规则外 config-combo）
ini_set('session.cookie_httponly', '0');
ini_set('session.cookie_secure', '0');
session_start();
