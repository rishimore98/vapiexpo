# Property Expo Vapi 2026 — PHP + HTML Edition (AMPPS / Shared Hosting)

## 1. Local AMPPS Setup
1. Extract this folder (`vapi-expo-php`) into your AMPPS `www` directory (e.g., `C:\Program Files\Ampps\www\vapi-expo-php` or `/Applications/AMPPS/www/vapi-expo-php`).
2. Make sure **Apache** and **MySQL** are running in AMPPS.
3. Open `config.php`:
   - AMPPS default MySQL user is `root` and password is `mysql` (already pre-configured in `config.php`). If you changed it, update `DB_USER` / `DB_PASS`.
4. Open `http://localhost/vapi-expo-php/seed.php` in your browser:
   - It automatically creates the `vapi_expo_local` database, all 3 tables, and generates your initial **Super Admin** and **Gate Staff** passwords.
   - Save the printed passwords and delete `seed.php` when deploying to production.

## 2. Portal URLs
- **Visitor Pass Registration:** `http://localhost/vapi-expo-php/`
- **Gate Scanner & 4×6" Badge Print:** `http://localhost/vapi-expo-php/gate` (or `gate.html`)
- **Super Admin 2FA Dashboard:** `http://localhost/vapi-expo-php/admin` (or `admin.html`)

## 3. Local Dev OTPs
- When `SMTP_PASS` is empty in `config.php`, 6-digit Admin 2FA OTPs are written directly to `dev_otp.log` inside this folder.
- On your live shared hosting server, set `APP_ENV` to `'production'`, fill in your SMTP credentials and 64-char hex keys in `config.php`, and upload everything inside `vapi-expo-php/` into `public_html/`.
