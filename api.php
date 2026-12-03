<?php
require_once __DIR__ . '/db.php';

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');

$isProd = (APP_ENV === 'production');

session_name('vapi_session');
session_set_cookie_params([
    'lifetime' => 12 * 3600,
    'path'     => '/',
    'secure'   => $isProd,
    'httponly' => true,
    'samesite' => 'Strict',
]);
session_start();

try {
    $pdo = getPdo();
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['detail' => 'Database connection failed (' . $e->getMessage() . '). Check config.php.']);
    exit;
}

// ============================================================================
// CRYPTO & VALIDATION HELPERS (AES-256-GCM + HMAC-SHA256 Blind Index)
// ============================================================================
$AES_KEY   = hex2bin(AES_MASTER_KEY_HEX);
$BLIND_KEY = hex2bin(BLIND_INDEX_KEY_HEX);

function jsonOut(int $status, array $payload): void {
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
    exit;
}

function base64url_encode(string $data): string {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function base64url_decode(string $data): string|false {
    $pad = strlen($data) % 4;
    if ($pad) $data .= str_repeat('=', 4 - $pad);
    return base64_decode(strtr($data, '-_', '+/'), true);
}

function encryptField(string $plaintext): string {
    global $AES_KEY;
    $iv  = random_bytes(12);
    $tag = '';
    $enc = openssl_encrypt($plaintext, 'aes-256-gcm', $AES_KEY, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    return base64url_encode($iv . $tag . $enc);
}

function decryptField(string $token): string {
    global $AES_KEY;
    $raw = base64url_decode($token);
    if ($raw === false || strlen($raw) < 28) {
        throw new RuntimeException('Corrupt encrypted data.');
    }
    $iv  = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ct  = substr($raw, 28);
    $dec = openssl_decrypt($ct, 'aes-256-gcm', $AES_KEY, OPENSSL_RAW_DATA, $iv, $tag);
    if ($dec === false) {
        throw new RuntimeException('Decryption failed.');
    }
    return $dec;
}

function computeBlindIndex(string $val): string {
    global $BLIND_KEY;
    return hash_hmac('sha256', $val, $BLIND_KEY);
}

function generateVapiPassId(string $category): string {
    $map   = ['Visitor' => 'VIS', 'Delegate' => 'DEL', 'Exhibitor' => 'EXH', 'VIP' => 'VIP'];
    $code  = $map[$category] ?? 'GEN';
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    $rand  = '';
    for ($i = 0; $i < 4; $i++) {
        $rand .= $chars[random_int(0, strlen($chars) - 1)];
    }
    return "VAPI-{$code}-{$rand}";
}

function createEncryptedQrToken(string $passCode): string {
    $nonce = bin2hex(random_bytes(2));
    return 'VAPIQR.' . encryptField("{$passCode}|{$nonce}");
}

function verifyQrOrCode(string $rawInput): string {
    $cleaned = mb_substr(trim($rawInput), 0, 300);
    if (str_starts_with($cleaned, 'VAPIQR.')) {
        try {
            $plain = decryptField(substr($cleaned, 7));
            $parts = explode('|', $plain);
            if (!empty($parts[0]) && preg_match('/^VAPI-[A-Z]{3}-[A-Z0-9]{4}$/', $parts[0])) {
                return $parts[0];
            }
        } catch (Throwable $e) {
        }
        jsonOut(400, ['detail' => 'Tampered or invalid encrypted QR code.']);
    }
    $upper = strtoupper($cleaned);
    if (preg_match('/^VAPI-[A-Z]{3}-[A-Z0-9]{4}$/', $upper)) {
        return $upper;
    }
    jsonOut(400, ['detail' => 'Unrecognized QR or VAPI Pass ID format.']);
    return '';
}

function cleanText(?string $v, int $max): string {
    $s = preg_replace('/[\x00-\x1F\x7F]/u', ' ', (string)($v ?? ''));
    $s = preg_replace('/\s+/u', ' ', trim($s));
    return mb_substr($s, 0, $max);
}

function stripMobilePrefix(?string $v): string {
    return preg_replace('/^(?:\+91[\-\s]?|0)/', '', trim((string)($v ?? '')));
}

function normalizeIdentifier(?string $raw): string {
    $v = mb_substr(strtolower(trim((string)($raw ?? ''))), 0, 150);
    return str_contains($v, '@') ? $v : stripMobilePrefix($v);
}

function maskEmail(string $email): string {
    [$local, $domain] = array_pad(explode('@', $email, 2), 2, '');
    return substr($local, 0, 2) . '***@' . $domain;
}

function utcNowStr(): string {
    return (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d H:i:s');
}

function todayInAppTz(): string {
    return (new DateTimeImmutable('now', new DateTimeZone(APP_TIMEZONE)))->format('Y-m-d');
}

function fmtTimeFromUtc(?string $utcStr): ?string {
    if (!$utcStr) return null;
    $dt = new DateTimeImmutable($utcStr, new DateTimeZone('UTC'));
    return $dt->setTimezone(new DateTimeZone(APP_TIMEZONE))->format('h:i A');
}

// ============================================================================
// AUTH, LOCKOUT & NATIVE SMTP OTP HELPERS
// ============================================================================
const MAX_WRONG_ATTEMPTS = 3;
const LOCKOUT_MINUTES    = 15;
const OTP_TTL_SECONDS    = 300;
const DUMMY_HASH         = '$2y$12$eImiTXuWVxfM37uY4JANjQ.W4kX2G4tQ6Q8l9X8oK7p3vJ4z5x6yW';

function verifyUserPassword(?array $user, string $password): bool {
    $tooLong = strlen($password) > 72;
    $hash    = $user['password_hash'] ?? DUMMY_HASH;
    $ok      = password_verify(substr($password, 0, 72), $hash);
    return ($user !== null) && $ok && !$tooLong;
}

function currentLock(?array $user): ?array {
    if (!empty($user['locked_until'])) {
        $lockTs = strtotime($user['locked_until'] . ' UTC');
        $nowTs  = time();
        if ($lockTs > $nowTs) {
            $secs = max(1, $lockTs - $nowTs);
            return [
                'status' => 423,
                'detail' => [
                    'code'              => 'ACCOUNT_BLOCKED',
                    'message'           => 'Account blocked after ' . MAX_WRONG_ATTEMPTS . ' wrong attempts.',
                    'retryAfterSeconds' => $secs,
                ],
            ];
        }
    }
    return null;
}

function checkAndIncrementDbAttempt(PDO $pdo, array $user, bool $isValid, string $errorLabel): array {
    $locked = currentLock($user);
    if ($locked) return ['ok' => false] + $locked;

    if ($isValid) {
        $stmt = $pdo->prepare('UPDATE admin_users SET failed_attempts = 0, locked_until = NULL WHERE id = ?');
        $stmt->execute([$user['id']]);
        return ['ok' => true];
    }

    $nowStr = utcNowStr();
    $stmt = $pdo->prepare("
        UPDATE admin_users
           SET failed_attempts = IF(locked_until IS NOT NULL AND locked_until <= ?, 1, failed_attempts + 1),
               locked_until    = IF(locked_until IS NOT NULL AND locked_until <= ?, NULL, locked_until)
         WHERE id = ?
    ");
    $stmt->execute([$nowStr, $nowStr, $user['id']]);

    $q = $pdo->prepare('SELECT failed_attempts FROM admin_users WHERE id = ?');
    $q->execute([$user['id']]);
    $attempts     = (int)$q->fetchColumn();
    $attemptsLeft = MAX_WRONG_ATTEMPTS - $attempts;

    if ($attemptsLeft <= 0) {
        $lockUntil = (new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->modify('+' . LOCKOUT_MINUTES . ' minutes')
            ->format('Y-m-d H:i:s');
        $u = $pdo->prepare('UPDATE admin_users SET locked_until = ? WHERE id = ?');
        $u->execute([$lockUntil, $user['id']]);

        return [
            'ok'     => false,
            'status' => 423,
            'detail' => [
                'code'              => 'ACCOUNT_BLOCKED',
                'message'           => MAX_WRONG_ATTEMPTS . ' wrong attempts. Account blocked for ' . LOCKOUT_MINUTES . ' minutes.',
                'retryAfterSeconds' => LOCKOUT_MINUTES * 60,
            ],
        ];
    }

    return [
        'ok'     => false,
        'status' => 401,
        'detail' => [
            'code'         => 'INVALID_ATTEMPT',
            'message'      => "{$errorLabel}. {$attemptsLeft} attempt(s) remaining before block.",
            'attemptsLeft' => $attemptsLeft,
        ],
    ];
}

function sendSmtpMail(string $toEmail, string $subject, string $body): bool {
    $pass = trim(SMTP_PASS);
    if ($pass === '') {
        if (APP_ENV === 'production') return false;
        $logLine = '[' . date('Y-m-d H:i:s') . "] DEV OTP -> {$toEmail} | {$subject}\n";
        @file_put_contents(__DIR__ . '/dev_otp.log', $logLine, FILE_APPEND);
        error_log($logLine);
        return true;
    }

    $host   = SMTP_HOST;
    $port   = (int)SMTP_PORT;
    $prefix = ($port === 465) ? 'ssl://' : '';
    $sock   = @fsockopen($prefix . $host, $port, $errno, $errstr, 12);
    if (!$sock) return false;

    $read = function () use ($sock) {
        $data = '';
        while ($line = fgets($sock, 515)) {
            $data .= $line;
            if (isset($line[3]) && $line[3] === ' ') break;
        }
        return $data;
    };
    $cmd = function (string $c, string $expect) use ($sock, $read): bool {
        fwrite($sock, $c . "\r\n");
        return str_starts_with($read(), $expect);
    };

    if (!str_starts_with($read(), '220')) { fclose($sock); return false; }
    if (!$cmd('EHLO ' . ($_SERVER['SERVER_NAME'] ?? 'localhost'), '250')) { fclose($sock); return false; }
    if ($port !== 465) {
        if (!$cmd('STARTTLS', '220')) { fclose($sock); return false; }
        stream_socket_enable_crypto($sock, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
        if (!$cmd('EHLO ' . ($_SERVER['SERVER_NAME'] ?? 'localhost'), '250')) { fclose($sock); return false; }
    }
    if (!$cmd('AUTH LOGIN', '334')) { fclose($sock); return false; }
    if (!$cmd(base64_encode(SMTP_USER), '334')) { fclose($sock); return false; }
    if (!$cmd(base64_encode($pass), '235')) { fclose($sock); return false; }
    if (!$cmd('MAIL FROM:<' . SMTP_FROM . '>', '250')) { fclose($sock); return false; }
    if (!$cmd('RCPT TO:<' . $toEmail . '>', '250')) { fclose($sock); return false; }
    if (!$cmd('DATA', '354')) { fclose($sock); return false; }

    $headers  = 'From: "' . SMTP_FROM_NAME . '" <' . SMTP_FROM . ">\r\n";
    $headers .= "To: <{$toEmail}>\r\n";
    $headers .= "Subject: {$subject}\r\n";
    $headers .= "MIME-Version: 1.0\r\n";
    $headers .= "Content-Type: text/plain; charset=UTF-8\r\n\r\n";

    fwrite($sock, $headers . $body . "\r\n.\r\n");
    $ok = str_starts_with($read(), '250');
    fwrite($sock, "QUIT\r\n");
    fclose($sock);
    return $ok;
}

function issueOtp(PDO $pdo, array $admin, string $purpose, string $label): bool {
    $inv = $pdo->prepare('UPDATE admin_email_otps SET is_used = 1 WHERE admin_id = ? AND purpose = ? AND is_used = 0');
    $inv->execute([$admin['id'], $purpose]);

    $otpCode   = (string)random_int(100000, 999999);
    $expiresAt = (new DateTimeImmutable('now', new DateTimeZone('UTC')))
        ->modify('+' . OTP_TTL_SECONDS . ' seconds')
        ->format('Y-m-d H:i:s');

    $ins = $pdo->prepare('INSERT INTO admin_email_otps (admin_id, purpose, otp_hash, expires_at) VALUES (?, ?, ?, ?)');
    $ins->execute([$admin['id'], $purpose, computeBlindIndex($otpCode), $expiresAt]);
    $otpId = $pdo->lastInsertId();

    $body = "Your 6-digit Property Expo Vapi 2026 verification code is: {$otpCode}\n\nValid for 5 minutes. If you did not request this, ignore this email.";
    $sent = sendSmtpMail($admin['email'], "{$otpCode} - Vapi Expo {$label} OTP", $body);
    if (!$sent) {
        $pdo->prepare('UPDATE admin_email_otps SET is_used = 1 WHERE id = ?')->execute([$otpId]);
    }
    return $sent;
}

function pcaOf(array $u): int {
    return !empty($u['password_changed_at']) ? strtotime($u['password_changed_at'] . ' UTC') : 0;
}

function startUserSession(array $user): void {
    session_regenerate_id(true);
    $_SESSION['user_id'] = (int)$user['id'];
    $_SESSION['pca']     = pcaOf($user);
    $_SESSION['exp']     = time() + (12 * 3600);
}

function clearUserSession(): void {
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
    }
    session_destroy();
}

function authenticate(PDO $pdo): array {
    if (empty($_SESSION['user_id']) || empty($_SESSION['exp']) || $_SESSION['exp'] < time()) {
        jsonOut(401, ['detail' => 'Authentication required.']);
    }
    $stmt = $pdo->prepare('SELECT * FROM admin_users WHERE id = ? AND is_active = 1');
    $stmt->execute([$_SESSION['user_id']]);
    $user = $stmt->fetch();
    if (!$user || pcaOf($user) !== (int)($_SESSION['pca'] ?? 0)) {
        clearUserSession();
        jsonOut(401, ['detail' => 'Session invalid. Please login again.']);
    }
    return $user;
}

function requireRole(PDO $pdo, array $allowedRoles): array {
    $user = authenticate($pdo);
    if (!in_array($user['role'], $allowedRoles, true)) {
        jsonOut(403, ['detail' => 'Insufficient permissions.']);
    }
    return $user;
}

// ============================================================================
// ROUTE DISPATCHER (Works via .htaccess OR directly via api.php?route=...)
// ============================================================================
$rawBody = file_get_contents('php://input');
$body    = $rawBody ? (json_decode($rawBody, true) ?? []) : [];

if (!empty($_GET['route'])) {
    $route = '/' . ltrim((string)$_GET['route'], '/');
} else {
    $uriPath = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
    $apiPos  = strpos($uriPath, '/api/');
    $route   = $apiPos !== false ? substr($uriPath, $apiPos) : $uriPath;
}

switch ($route) {
    case '/api/public/register':
        $name        = cleanText($body['name'] ?? '', 60);
        $company     = cleanText($body['company'] ?? '', 100);
        $designation = cleanText($body['designation'] ?? '', 80);
        $category    = (string)($body['category'] ?? '');
        $mobile      = stripMobilePrefix($body['mobile'] ?? '');
        $email       = mb_substr(strtolower(trim((string)($body['email'] ?? ''))), 0, 150);
        $agreed      = ($body['agreed'] ?? false) === true;

        if (!preg_match('/^[A-Za-z.\s]{3,60}$/', $name)) {
            jsonOut(422, ['detail' => 'Enter a valid full name (3–60 letters only).']);
        }
        if (mb_strlen($company) < 2 || mb_strlen($designation) < 2) {
            jsonOut(422, ['detail' => 'Company and designation are required.']);
        }
        if (!in_array($category, ['Visitor', 'Delegate', 'Exhibitor', 'VIP'], true)) {
            jsonOut(422, ['detail' => 'Invalid category.']);
        }
        if (!preg_match('/^[6-9]\d{9}$/', $mobile)) {
            jsonOut(422, ['detail' => 'Enter a valid 10-digit Indian mobile number.']);
        }
        if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            jsonOut(422, ['detail' => 'Invalid email format.']);
        }
        if (!$agreed) {
            jsonOut(422, ['detail' => 'You must agree to issue your event pass.']);
        }

        $duplicateMsg = 'This mobile number is already registered. Please use the pass you downloaded earlier, or ask the help desk at the venue.';
        $mobileHash   = computeBlindIndex($mobile);

        $chk = $pdo->prepare('SELECT id FROM event_registrations WHERE mobile_hash = ?');
        $chk->execute([$mobileHash]);
        if ($chk->fetch()) {
            jsonOut(409, ['detail' => $duplicateMsg]);
        }

        $today   = todayInAppTz();
        $nameEnc = encryptField($name);
        $compEnc = encryptField($company);
        $desgEnc = encryptField($designation);
        $mobEnc  = encryptField($mobile);
        $mailEnc = $email !== '' ? encryptField($email) : null;

        for ($attempt = 0; $attempt < 8; $attempt++) {
            $passCode = generateVapiPassId($category);
            try {
                $ins = $pdo->prepare("
                    INSERT INTO event_registrations
                    (pass_code, full_name_enc, company_enc, designation_enc, category, mobile_enc, mobile_hash, email_enc, consent_accepted, registered_date)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                ");
                $ins->execute([$passCode, $nameEnc, $compEnc, $desgEnc, $category, $mobEnc, $mobileHash, $mailEnc, $today]);

                jsonOut(200, [
                    'passCode'    => $passCode,
                    'encryptedQr' => createEncryptedQrToken($passCode),
                    'name'        => $name,
                    'company'     => $company,
                    'designation' => $designation,
                    'category'    => $category,
                ]);
            } catch (PDOException $e) {
                if (($e->errorInfo[1] ?? 0) !== 1062) throw $e;
                if (str_contains($e->getMessage(), 'mobile_hash')) {
                    jsonOut(409, ['detail' => $duplicateMsg]);
                }
            }
        }
        jsonOut(503, ['detail' => 'Could not generate a unique pass. Please try again.']);
        break;

    case '/api/auth/me':
        $u = authenticate($pdo);
        jsonOut(200, [
            'id'    => (int)$u['id'],
            'name'  => $u['full_name'],
            'email' => $u['email'],
            'role'  => $u['role'],
        ]);
        break;

    case '/api/auth/logout':
        clearUserSession();
        jsonOut(200, ['message' => 'Logged out']);
        break;

    case '/api/auth/gate-login':
        $ident    = normalizeIdentifier($body['identifier'] ?? '');
        $password = (string)($body['password'] ?? '');

        $stmt = $pdo->prepare('SELECT * FROM admin_users WHERE email = ? OR mobile = ?');
        $stmt->execute([$ident, $ident]);
        $user = $stmt->fetch() ?: null;

        $passOk = verifyUserPassword($user, $password);
        if (!$user) {
            jsonOut(401, ['detail' => 'Invalid credentials.']);
        }

        $check = checkAndIncrementDbAttempt($pdo, $user, $passOk, 'Wrong password');
        if (!$check['ok']) {
            jsonOut($check['status'], ['detail' => $check['detail']]);
        }

        if (!(int)$user['is_active']) {
            jsonOut(403, ['detail' => 'Account is inactive. Contact Super Admin.']);
        }

        startUserSession($user);
        jsonOut(200, ['name' => $user['full_name'], 'role' => $user['role']]);
        break;

    case '/api/gate/stats':
        requireRole($pdo, ['GATE_STAFF', 'SUPER_ADMIN']);
        $total   = (int)$pdo->query('SELECT COUNT(*) FROM event_registrations')->fetchColumn();
        $visited = (int)$pdo->query('SELECT COUNT(*) FROM event_registrations WHERE is_checked_in = 1')->fetchColumn();
        jsonOut(200, ['totalRegistered' => $total, 'totalVisited' => $visited]);
        break;

    case '/api/gate/verify':
        requireRole($pdo, ['GATE_STAFF', 'SUPER_ADMIN']);
        $passCode = verifyQrOrCode((string)($body['payload'] ?? ''));

        $stmt = $pdo->prepare('SELECT id, full_name_enc, company_enc, category, is_checked_in, checked_in_at FROM event_registrations WHERE pass_code = ?');
        $stmt->execute([$passCode]);
        $attendee = $stmt->fetch();

        if (!$attendee) {
            jsonOut(404, ['detail' => 'Pass not found in database.']);
        }

        $name     = decryptField($attendee['full_name_enc']);
        $company  = decryptField($attendee['company_enc']);
        $category = $attendee['category'];

        if ((int)$attendee['is_checked_in'] === 1) {
            jsonOut(200, [
                'status'      => 'DUPLICATE',
                'name'        => $name,
                'company'     => $company,
                'category'    => $category,
                'checkedInAt' => fmtTimeFromUtc($attendee['checked_in_at']),
            ]);
        }

        $nowUtc = utcNowStr();
        $upd    = $pdo->prepare('UPDATE event_registrations SET is_checked_in = 1, checked_in_at = ? WHERE id = ? AND is_checked_in = 0');
        $upd->execute([$nowUtc, $attendee['id']]);

        if ($upd->rowCount() !== 1) {
            $cur = $pdo->prepare('SELECT checked_in_at FROM event_registrations WHERE id = ?');
            $cur->execute([$attendee['id']]);
            jsonOut(200, [
                'status'      => 'DUPLICATE',
                'name'        => $name,
                'company'     => $company,
                'category'    => $category,
                'checkedInAt' => fmtTimeFromUtc($cur->fetchColumn() ?: $nowUtc),
            ]);
        }

        jsonOut(200, [
            'status'      => 'VALID',
            'name'        => $name,
            'company'     => $company,
            'category'    => $category,
            'checkedInAt' => fmtTimeFromUtc($nowUtc),
        ]);
        break;

    case '/api/auth/admin/step1':
        $ident    = normalizeIdentifier($body['identifier'] ?? '');
        $password = (string)($body['password'] ?? '');

        $stmt = $pdo->prepare('SELECT * FROM admin_users WHERE (email = ? OR mobile = ?) AND is_active = 1');
        $stmt->execute([$ident, $ident]);
        $user = $stmt->fetch() ?: null;

        $passOk = verifyUserPassword($user, $password);
        if (!$user) {
            jsonOut(401, ['detail' => 'Invalid credentials.']);
        }

        $check = checkAndIncrementDbAttempt($pdo, $user, $passOk, 'Wrong password');
        if (!$check['ok']) {
            jsonOut($check['status'], ['detail' => $check['detail']]);
        }

        if ($user['role'] !== 'SUPER_ADMIN') {
            jsonOut(403, ['detail' => 'Super Admin privileges required.']);
        }

        if (!issueOtp($pdo, $user, 'LOGIN_2FA', 'Admin Login')) {
            jsonOut(502, ['detail' => 'Could not send the OTP e-mail. Please try again shortly.']);
        }

        jsonOut(200, ['message' => 'OTP sent to email', 'maskedEmail' => maskEmail($user['email'])]);
        break;

    case '/api/auth/admin/step2':
        $ident = normalizeIdentifier($body['identifier'] ?? '');
        $otp   = trim((string)($body['otp'] ?? ''));

        $stmt = $pdo->prepare("SELECT * FROM admin_users WHERE (email = ? OR mobile = ?) AND role = 'SUPER_ADMIN' AND is_active = 1");
        $stmt->execute([$ident, $ident]);
        $user = $stmt->fetch();
        if (!$user) {
            jsonOut(401, ['detail' => 'Invalid verification request.']);
        }

        $locked = currentLock($user);
        if ($locked) {
            jsonOut($locked['status'], ['detail' => $locked['detail']]);
        }

        $otpQ = $pdo->prepare("SELECT * FROM admin_email_otps WHERE admin_id = ? AND purpose = 'LOGIN_2FA' AND is_used = 0 AND expires_at > ? ORDER BY id DESC LIMIT 1");
        $otpQ->execute([$user['id'], utcNowStr()]);
        $otpRec = $otpQ->fetch();
        if (!$otpRec) {
            jsonOut(401, ['detail' => 'OTP expired. Please login again.']);
        }

        $validOtp = preg_match('/^\d{6}$/', $otp) && hash_equals($otpRec['otp_hash'], computeBlindIndex($otp));
        if (!$validOtp) {
            $pdo->prepare('UPDATE admin_email_otps SET attempts = attempts + 1 WHERE id = ?')->execute([$otpRec['id']]);
            $pdo->prepare('UPDATE admin_email_otps SET is_used = 1 WHERE id = ? AND attempts >= ?')->execute([$otpRec['id'], MAX_WRONG_ATTEMPTS]);
            $check = checkAndIncrementDbAttempt($pdo, $user, false, 'Wrong Email OTP');
            jsonOut($check['status'], ['detail' => $check['detail']]);
        }

        $use = $pdo->prepare('UPDATE admin_email_otps SET is_used = 1 WHERE id = ? AND is_used = 0');
        $use->execute([$otpRec['id']]);
        if ($use->rowCount() !== 1) {
            jsonOut(401, ['detail' => 'OTP already used. Please login again.']);
        }

        $pdo->prepare('UPDATE admin_users SET failed_attempts = 0, locked_until = NULL WHERE id = ?')->execute([$user['id']]);
        startUserSession($user);

        jsonOut(200, ['name' => $user['full_name'], 'email' => $user['email'], 'role' => $user['role']]);
        break;

    case '/api/admin/registrations':
        requireRole($pdo, ['SUPER_ADMIN']);
        $regDate = (string)($body['reg_date'] ?? '');
        $cols    = "*, DATE_FORMAT(registered_date, '%Y-%m-%d') AS registered_date_str";

        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $regDate)) {
            $stmt = $pdo->prepare("SELECT {$cols} FROM event_registrations WHERE registered_date = ? ORDER BY id DESC");
            $stmt->execute([$regDate]);
        } else {
            $stmt = $pdo->query("SELECT {$cols} FROM event_registrations ORDER BY id DESC");
        }

        $out = [];
        foreach ($stmt->fetchAll() as $r) {
            $out[] = [
                'id'           => (int)$r['id'],
                'passCode'     => $r['pass_code'],
                'name'         => decryptField($r['full_name_enc']),
                'company'      => decryptField($r['company_enc']),
                'designation'  => decryptField($r['designation_enc']),
                'category'     => $r['category'],
                'mobile'       => decryptField($r['mobile_enc']),
                'email'        => $r['email_enc'] ? decryptField($r['email_enc']) : null,
                'registeredAt' => $r['registered_date_str'],
                'checkedIn'    => (bool)$r['is_checked_in'],
                'checkedInAt'  => fmtTimeFromUtc($r['checked_in_at']),
            ];
        }
        jsonOut(200, $out);
        break;

    case '/api/admin/users/list':
        requireRole($pdo, ['SUPER_ADMIN']);
        $role = (($body['role'] ?? '') === 'SUPER_ADMIN') ? 'SUPER_ADMIN' : 'GATE_STAFF';
        $stmt = $pdo->prepare('SELECT id, full_name, email, mobile, role, is_active, created_at FROM admin_users WHERE role = ? ORDER BY id DESC');
        $stmt->execute([$role]);
        $users = array_map(fn($u) => [
            'id'        => (int)$u['id'],
            'full_name' => $u['full_name'],
            'email'     => $u['email'],
            'mobile'    => $u['mobile'],
            'role'      => $u['role'],
            'is_active' => (bool)$u['is_active'],
        ], $stmt->fetchAll());
        jsonOut(200, ['role' => $role, 'users' => $users]);
        break;

    case '/api/admin/users':
    case '/api/admin/users/create':
        requireRole($pdo, ['SUPER_ADMIN']);
        $fullName = cleanText($body['full_name'] ?? '', 100);
        $email    = mb_substr(strtolower(trim((string)($body['email'] ?? ''))), 0, 150);
        $mobile   = stripMobilePrefix($body['mobile'] ?? '');
        $password = (string)($body['password'] ?? '');
        $role     = (($body['role'] ?? '') === 'SUPER_ADMIN') ? 'SUPER_ADMIN' : 'GATE_STAFF';

        if (mb_strlen($fullName) < 3 || !filter_var($email, FILTER_VALIDATE_EMAIL) || !preg_match('/^[6-9]\d{9}$/', $mobile)) {
            jsonOut(422, ['detail' => 'Enter valid name, email, and 10-digit mobile.']);
        }
        if (strlen($password) < 8 || strlen($password) > 72) {
            jsonOut(422, ['detail' => 'Password must be 8-72 characters.']);
        }

        $dup = $pdo->prepare('SELECT id FROM admin_users WHERE email = ? OR mobile = ?');
        $dup->execute([$email, $mobile]);
        if ($dup->fetch()) {
            jsonOut(409, ['detail' => 'Email or mobile already exists.']);
        }

        $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
        $ins  = $pdo->prepare('INSERT INTO admin_users (full_name, email, mobile, password_hash, role) VALUES (?, ?, ?, ?, ?)');
        $ins->execute([$fullName, $email, $mobile, $hash, $role]);
        jsonOut(200, ['message' => "{$role} account created securely."]);
        break;

    case '/api/admin/users/update':
        $caller = requireRole($pdo, ['SUPER_ADMIN']);
        $id     = (int)($body['id'] ?? 0);
        $role   = (($body['role'] ?? '') === 'SUPER_ADMIN') ? 'SUPER_ADMIN' : 'GATE_STAFF';
        if ($id <= 0) jsonOut(422, ['detail' => 'User id is required.']);

        $stmt = $pdo->prepare('SELECT * FROM admin_users WHERE id = ? AND role = ?');
        $stmt->execute([$id, $role]);
        $curr = $stmt->fetch();
        if (!$curr) jsonOut(404, ['detail' => "{$role} account not found."]);

        $fullName = array_key_exists('full_name', $body) ? cleanText($body['full_name'], 100) : $curr['full_name'];
        $email    = array_key_exists('email', $body) ? mb_substr(strtolower(trim((string)$body['email'])), 0, 150) : $curr['email'];
        $mobile   = array_key_exists('mobile', $body) ? stripMobilePrefix($body['mobile']) : $curr['mobile'];
        $isActive = is_bool($body['is_active'] ?? null) ? ($body['is_active'] ? 1 : 0) : (int)$curr['is_active'];

        if (mb_strlen($fullName) < 3 || !filter_var($email, FILTER_VALIDATE_EMAIL) || !preg_match('/^[6-9]\d{9}$/', $mobile)) {
            jsonOut(422, ['detail' => 'Enter valid name, email, and 10-digit mobile.']);
        }
        if ($id === (int)$caller['id'] && !$isActive) {
            jsonOut(400, ['detail' => 'You cannot deactivate your own account.']);
        }

        $dup = $pdo->prepare('SELECT id FROM admin_users WHERE (email = ? OR mobile = ?) AND id <> ?');
        $dup->execute([$email, $mobile, $id]);
        if ($dup->fetch()) {
            jsonOut(409, ['detail' => 'Email or mobile already used by another account.']);
        }

        $upd = $pdo->prepare('UPDATE admin_users SET full_name = ?, email = ?, mobile = ?, is_active = ? WHERE id = ? AND role = ?');
        $upd->execute([$fullName, $email, $mobile, $isActive, $id, $role]);
        jsonOut(200, ['message' => "{$role} updated successfully."]);
        break;

    case '/api/admin/users/set-password':
        $caller   = requireRole($pdo, ['SUPER_ADMIN']);
        $id       = (int)($body['id'] ?? 0);
        $role     = (($body['role'] ?? '') === 'SUPER_ADMIN') ? 'SUPER_ADMIN' : 'GATE_STAFF';
        $password = (string)($body['password'] ?? '');

        if ($id <= 0) jsonOut(422, ['detail' => 'User id is required.']);
        if (strlen($password) < 8 || strlen($password) > 72) {
            jsonOut(422, ['detail' => 'Password must be 8-72 characters.']);
        }
        if ($id === (int)$caller['id']) {
            jsonOut(400, ['detail' => 'Use "Change Password" (with OTP) for your own account.']);
        }

        $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
        $upd  = $pdo->prepare('UPDATE admin_users SET password_hash = ?, password_changed_at = ?, failed_attempts = 0, locked_until = NULL WHERE id = ? AND role = ?');
        $upd->execute([$hash, utcNowStr(), $id, $role]);
        if ($upd->rowCount() === 0) jsonOut(404, ['detail' => "{$role} account not found."]);

        jsonOut(200, ['message' => "{$role} password updated directly."]);
        break;

    case '/api/admin/users/delete':
        $caller = requireRole($pdo, ['SUPER_ADMIN']);
        $id     = (int)($body['id'] ?? 0);
        $role   = (($body['role'] ?? '') === 'SUPER_ADMIN') ? 'SUPER_ADMIN' : 'GATE_STAFF';
        if ($id <= 0) jsonOut(422, ['detail' => 'User id is required.']);
        if ($id === (int)$caller['id']) {
            jsonOut(400, ['detail' => 'You cannot delete your own active account.']);
        }

        $del = $pdo->prepare('DELETE FROM admin_users WHERE id = ? AND role = ?');
        $del->execute([$id, $role]);
        if ($del->rowCount() === 0) jsonOut(404, ['detail' => "{$role} account not found."]);

        jsonOut(200, ['message' => "{$role} account deleted."]);
        break;

    case '/api/admin/password/request-otp':
        $admin = requireRole($pdo, ['SUPER_ADMIN']);
        if (!issueOtp($pdo, $admin, 'PASSWORD_CHANGE', 'Password Change')) {
            jsonOut(502, ['detail' => 'Could not send the OTP e-mail. Please try again shortly.']);
        }
        jsonOut(200, ['message' => 'OTP sent to your registered email.', 'maskedEmail' => maskEmail($admin['email'])]);
        break;

    case '/api/admin/password/confirm':
        $admin           = requireRole($pdo, ['SUPER_ADMIN']);
        $currentPassword = (string)($body['current_password'] ?? '');
        $newPassword     = (string)($body['new_password'] ?? '');
        $otp             = trim((string)($body['otp'] ?? ''));

        if (strlen($newPassword) < 8 || strlen($newPassword) > 72) {
            jsonOut(422, ['detail' => 'New password must be 8-72 characters.']);
        }
        if ($currentPassword === $newPassword) {
            jsonOut(400, ['detail' => 'New password must be different.']);
        }

        $currOk = verifyUserPassword($admin, $currentPassword);
        $check  = checkAndIncrementDbAttempt($pdo, $admin, $currOk, 'Current password is incorrect');
        if (!$check['ok']) {
            jsonOut($check['status'], ['detail' => $check['detail']]);
        }

        $otpQ = $pdo->prepare("SELECT * FROM admin_email_otps WHERE admin_id = ? AND purpose = 'PASSWORD_CHANGE' AND is_used = 0 AND expires_at > ? ORDER BY id DESC LIMIT 1");
        $otpQ->execute([$admin['id'], utcNowStr()]);
        $otpRec = $otpQ->fetch();
        if (!$otpRec) {
            jsonOut(400, ['detail' => 'OTP expired or not requested.']);
        }

        $validOtp = preg_match('/^\d{6}$/', $otp) && hash_equals($otpRec['otp_hash'], computeBlindIndex($otp));
        if (!$validOtp) {
            $pdo->prepare('UPDATE admin_email_otps SET attempts = attempts + 1 WHERE id = ?')->execute([$otpRec['id']]);
            $pdo->prepare('UPDATE admin_email_otps SET is_used = 1 WHERE id = ? AND attempts >= ?')->execute([$otpRec['id'], MAX_WRONG_ATTEMPTS]);
            $otpCheck = checkAndIncrementDbAttempt($pdo, $admin, false, 'Wrong Email OTP');
            jsonOut($otpCheck['status'], ['detail' => $otpCheck['detail']]);
        }

        $use = $pdo->prepare('UPDATE admin_email_otps SET is_used = 1 WHERE id = ? AND is_used = 0');
        $use->execute([$otpRec['id']]);
        if ($use->rowCount() !== 1) {
            jsonOut(400, ['detail' => 'OTP already used. Request a new one.']);
        }

        $newHash = password_hash($newPassword, PASSWORD_BCRYPT, ['cost' => 12]);
        $pdo->prepare('UPDATE admin_users SET password_hash = ?, password_changed_at = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?')
            ->execute([$newHash, utcNowStr(), $admin['id']]);

        clearUserSession();
        jsonOut(200, ['message' => 'Password changed successfully. Please sign in with your new password.']);
        break;

    default:
        jsonOut(404, ['detail' => 'Not found.']);
}
