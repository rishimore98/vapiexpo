<?php
// Prevent direct access
if (basename($_SERVER['PHP_SELF']) === basename(__FILE__)) {
    http_response_code(403);
    exit('Forbidden');
}

define('APP_ENV', 'development'); // Change to 'production' on live server
define('APP_TIMEZONE', 'Asia/Kolkata');
date_default_timezone_set(APP_TIMEZONE);

// MySQL Database Settings
// Note: Default AMPPS password is 'mysql' (XAMPP is '' empty). Update if yours differs.
define('DB_HOST', '127.0.0.1');
define('DB_NAME', 'vapi_expo_local');
define('DB_USER', 'root');
define('DB_PASS', 'admin');

// 64-character hex keys (32 bytes) for AES-256-GCM & HMAC-SHA256 Blind Index
// Generate new ones via: php -r "echo bin2hex(random_bytes(32)) . PHP_EOL;"
define('AES_MASTER_KEY_HEX', '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef');
define('BLIND_INDEX_KEY_HEX', 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210');

// SMTP Settings (Leave SMTP_PASS empty in local dev -> OTP logs to dev_otp.log & PHP error_log)
define('SMTP_HOST', 'smtp.hostinger.com');
define('SMTP_PORT', 465);
define('SMTP_USER', 'security@yourdomain.in');
define('SMTP_PASS', '');
define('SMTP_FROM', 'security@yourdomain.in');
define('SMTP_FROM_NAME', 'Vapi Expo Security');
