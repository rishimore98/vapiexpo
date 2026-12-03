<?php
if (basename($_SERVER['PHP_SELF']) === basename(__FILE__)) {
    http_response_code(403);
    exit('Forbidden');
}

require_once __DIR__ . '/config.php';

function getPdo(): PDO {
    static $pdo = null;
    if ($pdo !== null) return $pdo;

    $opts = [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ];

    try {
        $pdo = new PDO(
            'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4',
            DB_USER,
            DB_PASS,
            $opts
        );
    } catch (PDOException $e) {
        // Auto-create database in local dev if it doesn't exist yet (Error 1049)
        if ((int)($e->errorInfo[1] ?? 0) === 1049) {
            $tmp = new PDO('mysql:host=' . DB_HOST . ';charset=utf8mb4', DB_USER, DB_PASS, $opts);
            $safeDb = preg_replace('/[^a-zA-Z0-9_]/', '', DB_NAME);
            $tmp->exec("CREATE DATABASE IF NOT EXISTS `{$safeDb}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
            $pdo = new PDO(
                'mysql:host=' . DB_HOST . ';dbname=' . $safeDb . ';charset=utf8mb4',
                DB_USER,
                DB_PASS,
                $opts
            );
        } else {
            throw $e;
        }
    }

    $pdo->exec("SET time_zone = '+00:00'");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS event_registrations (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            pass_code VARCHAR(20) NOT NULL UNIQUE,
            full_name_enc TEXT NOT NULL,
            company_enc TEXT NOT NULL,
            designation_enc TEXT NOT NULL,
            category VARCHAR(30) NOT NULL,
            mobile_enc TEXT NOT NULL,
            mobile_hash VARCHAR(64) NOT NULL UNIQUE,
            email_enc TEXT NULL,
            consent_accepted TINYINT(1) NOT NULL DEFAULT 1,
            is_checked_in TINYINT(1) NOT NULL DEFAULT 0,
            checked_in_at DATETIME NULL,
            registered_date DATE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_reg_date (registered_date),
            INDEX idx_checked_in (is_checked_in)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS admin_users (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            full_name VARCHAR(100) NOT NULL,
            email VARCHAR(150) NOT NULL UNIQUE,
            mobile VARCHAR(15) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            role ENUM('SUPER_ADMIN', 'GATE_STAFF') NOT NULL DEFAULT 'GATE_STAFF',
            is_active TINYINT(1) NOT NULL DEFAULT 1,
            failed_attempts INT NOT NULL DEFAULT 0,
            locked_until DATETIME NULL,
            password_changed_at DATETIME NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS admin_email_otps (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            admin_id BIGINT NOT NULL,
            purpose ENUM('LOGIN_2FA', 'PASSWORD_CHANGE') NOT NULL,
            otp_hash VARCHAR(64) NOT NULL,
            expires_at DATETIME NOT NULL,
            attempts INT NOT NULL DEFAULT 0,
            is_used TINYINT(1) NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (admin_id) REFERENCES admin_users(id) ON DELETE CASCADE,
            INDEX idx_otp_lookup (admin_id, purpose, is_used)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    ");

    return $pdo;
}
