<?php
require_once __DIR__ . '/db.php';
header('Content-Type: text/plain; charset=utf-8');

try {
    $pdo = getPdo();

    $adminEmail  = 'admin@vapiexpo.in';
    $adminMobile = '7818999505';
    $adminName   = 'Pradeep Tachak';

    $gateEmail   = 'gate1@vapiexpo.in';
    $gateMobile  = '9876543210';
    $gateName    = 'Vapi Gate Desk 1';

    $adminPass = rtrim(strtr(base64_encode(random_bytes(12)), '+/', '-_'), '=');
    $gatePass  = rtrim(strtr(base64_encode(random_bytes(12)), '+/', '-_'), '=');

    $chk = $pdo->prepare('SELECT id FROM admin_users WHERE email = ?');
    $chk->execute([$adminEmail]);
    if ($chk->fetch()) {
        echo "Seed accounts already exist. Nothing to do.\n";
        exit;
    }

    $ins = $pdo->prepare('INSERT INTO admin_users (full_name, email, mobile, password_hash, role) VALUES (?, ?, ?, ?, ?), (?, ?, ?, ?, ?)');
    $ins->execute([
        $adminName, $adminEmail, $adminMobile, password_hash($adminPass, PASSWORD_BCRYPT, ['cost' => 12]), 'SUPER_ADMIN',
        $gateName,  $gateEmail,  $gateMobile,  password_hash($gatePass,  PASSWORD_BCRYPT, ['cost' => 12]), 'GATE_STAFF',
    ]);

    echo "Database & tables verified! Seeded accounts (shown once - store safely, then DELETE seed.php):\n\n";
    echo "  SUPER_ADMIN : {$adminEmail}  /  {$adminPass}\n";
    echo "  GATE_STAFF  : {$gateEmail}  /  {$gatePass}\n\n";
    echo "Note: In local AMPPS/XAMPP dev, Admin 2FA OTPs are saved in dev_otp.log inside this folder.\n";
} catch (Throwable $e) {
    echo "Seeding failed: " . $e->getMessage() . "\n";
    echo "Check DB_HOST, DB_USER, DB_PASS in config.php (AMPPS default password is 'mysql', XAMPP is '').\n";
}
