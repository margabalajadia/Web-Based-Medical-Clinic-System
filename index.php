<?php
session_start();
require_once __DIR__ . "/config/db.php";
require_once __DIR__ . "/config/mailer.php";
require_once __DIR__ . "/includes/mailer.php";

$login_error = '';

// ── CSRF token ─────────────────────────────────────────────────────────────
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// ══════════════════════════════════════════════════════════════════════════
// AJAX ENDPOINT — Forgot Password (JSON responses)
// ══════════════════════════════════════════════════════════════════════════
if (isset($_POST['fp_action'])) {
    // Set response header first to ensure JSON
    header('Content-Type: application/json; charset=utf-8');
    
    // Catch all errors and exceptions
    set_error_handler(function($errno, $errstr, $errfile, $errline) {
        error_log("PHP Error: [$errno] $errstr in $errfile:$errline");
        http_response_code(500);
        exit(json_encode(['ok' => false, 'msg' => 'Server error occurred.']));
    });
    
    set_exception_handler(function($e) {
        error_log("Exception: " . $e->getMessage());
        http_response_code(500);
        exit(json_encode(['ok' => false, 'msg' => 'Server error occurred.']));
    });

    function fp_json(bool $ok, string $msg, array $extra = []): void {
        echo json_encode(array_merge(['ok' => $ok, 'msg' => $msg], $extra));
        exit();
    }

    function generate_otp(): string {
        return str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    }

    /**
     * send_otp_email()
     * Uses PHPMailer for professional branded OTP emails
     */
    function send_otp_email(string $to, string $otp): bool {
        return send_otp_email_phpmailer($to, $otp);
    }

    $action = $_POST['fp_action'];

    if ($action === 'send_otp') {
        $email = trim($_POST['email'] ?? '');
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) fp_json(false, 'Please enter a valid email address.');
        if (!isset($_SESSION['fp_requests']))   $_SESSION['fp_requests']  = 0;
        if (!isset($_SESSION['fp_lock_until'])) $_SESSION['fp_lock_until'] = 0;
        if (time() < $_SESSION['fp_lock_until']) { $wait = $_SESSION['fp_lock_until'] - time(); fp_json(false, "Too many requests. Please wait {$wait} second(s)."); }
        $last = $_SESSION['fp_last_sent'] ?? 0;
        if (time() - $last < 60) { $wait = 60 - (time() - $last); fp_json(false, "Please wait {$wait} second(s) before requesting a new OTP."); }
        $stmt = mysqli_prepare($c, "SELECT user_id, email FROM users WHERE email = ? AND (is_active IS NULL OR is_active = 1) LIMIT 1");
        if (!$stmt) fp_json(false, 'Could not check that email. Please try again later.');
        mysqli_stmt_bind_param($stmt, "s", $email);
        mysqli_stmt_execute($stmt);
        $user = mysqli_fetch_assoc(mysqli_stmt_get_result($stmt));

        // Validate: email must exist in the database first
        if (!$user) {
            fp_json(false, 'No account found with that email address.');
        }

        $otp = generate_otp();
        $_SESSION['fp_user_id']   = $user['user_id'];
        $_SESSION['fp_email']     = $user['email'];
        $_SESSION['fp_otp_hash']  = password_hash($otp, PASSWORD_DEFAULT);
        $_SESSION['fp_otp_exp']   = time() + 600;
        $_SESSION['fp_otp_tries'] = 0;

        $email_sent = send_otp_email($user['email'], $otp);
        if (!$email_sent) {
            fp_json(false, 'Could not send OTP email. Please try again later.');
        }

        $_SESSION['fp_requests']++;
        if ($_SESSION['fp_requests'] >= 5) $_SESSION['fp_lock_until'] = time() + 300;
        $_SESSION['fp_last_sent']     = time();
        $_SESSION['fp_display_email'] = $email;
        $_SESSION['fp_step']          = 2;
        fp_json(true, 'OTP sent! Check your inbox (and spam folder).', ['step' => 2]);
    }

    if ($action === 'verify_otp') {
        $entered = trim($_POST['otp'] ?? '');
        if (strlen($entered) !== 6 || !ctype_digit($entered)) fp_json(false, 'Please enter the complete 6-digit code.');
        if (empty($_SESSION['fp_otp_hash'])) fp_json(false, 'No OTP found. Please request a new one.');
        if (time() > ($_SESSION['fp_otp_exp'] ?? 0)) {
            unset($_SESSION['fp_otp_hash'], $_SESSION['fp_otp_exp'], $_SESSION['fp_step']);
            fp_json(false, 'Your OTP has expired. Please request a new one.', ['expired' => true]);
        }
        $_SESSION['fp_otp_tries'] = ($_SESSION['fp_otp_tries'] ?? 0) + 1;
        if ($_SESSION['fp_otp_tries'] > 5) {
            unset($_SESSION['fp_otp_hash'], $_SESSION['fp_otp_exp'], $_SESSION['fp_user_id'], $_SESSION['fp_step']);
            fp_json(false, 'Too many incorrect attempts. Please start over.', ['reset' => true]);
        }
        if (!password_verify($entered, $_SESSION['fp_otp_hash'])) {
            $left = 5 - $_SESSION['fp_otp_tries'];
            fp_json(false, "Incorrect OTP. {$left} attempt(s) remaining.");
        }
        $_SESSION['fp_step']     = 3;
        $_SESSION['fp_verified'] = true;
        unset($_SESSION['fp_otp_hash'], $_SESSION['fp_otp_exp']);
        fp_json(true, 'Identity verified! Set your new password.', ['step' => 3]);
    }

    if ($action === 'reset_password') {
    if (empty($_SESSION['fp_verified']) || empty($_SESSION['fp_user_id'])) 
        fp_json(false, 'Session expired. Please start over.', ['reset' => true]);

    $new  = $_POST['new_password']     ?? '';
    $conf = $_POST['confirm_password'] ?? '';

    if (strlen($new) < 8) fp_json(false, 'Password must be at least 8 characters.');
    if ($new !== $conf)   fp_json(false, 'Passwords do not match.');

    $hash   = password_hash($new, PASSWORD_DEFAULT);
    $userId = (int) $_SESSION['fp_user_id'];

    // Check connection is alive
    if (!$c || mysqli_connect_errno()) {
        fp_json(false, 'Database connection lost. Please try again.');
    }

    // Check user exists first
    $check = mysqli_prepare($c, "SELECT user_id FROM users WHERE user_id = ?");
    if (!$check) fp_json(false, 'DB error (check): ' . mysqli_error($c));
    mysqli_stmt_bind_param($check, "i", $userId);
    mysqli_stmt_execute($check);
    $checkResult = mysqli_stmt_get_result($check);
    if (!$checkResult || mysqli_num_rows($checkResult) === 0) {
        fp_json(false, "User ID $userId not found in database.");
    }

    // Try update with only password_hash first to isolate the issue
    $stmt = mysqli_prepare($c, "UPDATE users SET password_hash = ? WHERE user_id = ?");
    if (!$stmt) {
        fp_json(false, 'DB prepare error: ' . mysqli_error($c));
    }
    mysqli_stmt_bind_param($stmt, "si", $hash, $userId);
    $executed = mysqli_stmt_execute($stmt);
    if (!$executed) {
        fp_json(false, 'DB execute error: ' . mysqli_stmt_error($stmt));
    }

    $affected = mysqli_stmt_affected_rows($stmt);
    if ($affected === 0) {
        fp_json(false, 'No rows updated — user_id may not match or password was identical.');
    }

    // Also update password_plain if the column exists (optional, separate query)
    $stmtPlain = mysqli_prepare($c, "UPDATE users SET password_plain = ? WHERE user_id = ?");
    if ($stmtPlain) {
        mysqli_stmt_bind_param($stmtPlain, "si", $new, $userId);
        mysqli_stmt_execute($stmtPlain); // fail silently if column missing
    }

    // Clear session
    foreach (['fp_step','fp_user_id','fp_email','fp_display_email','fp_otp_hash',
              'fp_otp_exp','fp_otp_tries','fp_verified','fp_requests',
              'fp_lock_until','fp_last_sent'] as $k) unset($_SESSION[$k]);

   fp_json(true, 'Password reset successfully!', ['step' => 0]);
}

    fp_json(false, 'Unknown action.');
} // ← this closes if (isset($_POST['fp_action']))

// ══════════════════════════════════════════════════════════════════════════
// LOGIN HANDLER

if (isset($_POST['signin'])) {
    if (empty($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $login_error = "Invalid request. Please try again.";
    } else {
        if (!isset($_SESSION['login_attempts']))  $_SESSION['login_attempts'] = 0;
        if (!isset($_SESSION['lockout_until']))   $_SESSION['lockout_until']  = 0;
        if (time() < $_SESSION['lockout_until']) {
            $wait = $_SESSION['lockout_until'] - time();
            $login_error = "Too many failed attempts. Please wait {$wait} second(s).";
        } else {
            $identifier = trim($_POST['identifier']);
            $password   = $_POST['password'];
            if (empty($identifier) || empty($password)) {
                $login_error = "Please fill in all fields.";
            } else {
                $sql = "
                    SELECT u.user_id, u.email, u.password_hash, u.role, u.is_active,
                           s.student_id, s.student_number,
                           e.employee_id, e.employee_number,
                           ms.staff_id, ms.license_number
                    FROM users u
                    LEFT JOIN students      s  ON s.user_id  = u.user_id
                    LEFT JOIN employees     e  ON e.user_id  = u.user_id
                    LEFT JOIN medical_staff ms ON ms.user_id = u.user_id
                    WHERE u.email = ? OR s.student_number = ? OR e.employee_number = ? OR ms.license_number = ?
                    LIMIT 1";
                $stmt = mysqli_prepare($c, $sql);
                mysqli_stmt_bind_param($stmt, "ssss", $identifier, $identifier, $identifier, $identifier);
                mysqli_stmt_execute($stmt);
                $user = mysqli_fetch_assoc(mysqli_stmt_get_result($stmt));
                if (!$user || !password_verify($password, $user['password_hash'])) {
                    $_SESSION['login_attempts']++;
                    if ($_SESSION['login_attempts'] >= 5) { $_SESSION['lockout_until'] = time() + 60; $login_error = "Too many failed attempts. Please wait 60 seconds."; }
                    else { $r = 5 - $_SESSION['login_attempts']; $login_error = "Invalid credentials. {$r} attempt(s) remaining before lockout."; }
                } elseif (!$user['is_active']) {
                    $login_error = "Your account is inactive. Please contact the clinic.";
                } else {
                    session_regenerate_id(true);
                    $_SESSION['login_attempts'] = 0;
                    $_SESSION['lockout_until']  = 0;
                    $_SESSION['csrf_token']     = bin2hex(random_bytes(32));
                    $_SESSION['user_id']        = $user['user_id'];
                    $_SESSION['email']          = $user['email'];
                    $_SESSION['role']           = $user['role'];

                    // ── Update last_login timestamp ──────────────────────────
                    $uid = $user['user_id'];
                    mysqli_query($c, "UPDATE users SET last_login = NOW() WHERE user_id = $uid");

                    // ── Write to activity_logs (if table exists) ─────────────
                    $ip        = $_SERVER['REMOTE_ADDR'] ?? '';
                    $role_safe = mysqli_real_escape_string($c, $user['role']);
                    $desc      = mysqli_real_escape_string($c,
                        ucfirst($user['role']) . ' login: ' . $user['email']
                    );
                    mysqli_query($c, "
                        INSERT IGNORE INTO activity_logs
                            (user_id, activity_type, description, module, ip_address, created_at)
                        VALUES
                            ($uid, 'user_login', '$desc', 'auth', '$ip', NOW())
                    ");

                    // ── Write to audit_logs (if table exists) ────────────────
                    mysqli_query($c, "
                        INSERT IGNORE INTO audit_logs
                            (user_id, action, table_affected, record_id, notes, ip_address, created_at)
                        VALUES
                            ($uid, 'LOGIN', 'users', $uid, '$role_safe', '$ip', NOW())
                    ");

                    switch ($user['role']) {
                        case 'student':       $_SESSION['profile_id'] = $user['student_id'];  $_SESSION['id_number'] = $user['student_number'];  header("Location: student/dashboard.php"); break;
                        case 'employee':      $_SESSION['profile_id'] = $user['employee_id']; $_SESSION['id_number'] = $user['employee_number']; header("Location: employee/dashboard.php"); break;
                        case 'medical_staff': $_SESSION['profile_id'] = $user['staff_id'];    $_SESSION['id_number'] = $user['license_number'];  header("Location: medical/medical_dashboard.php"); break;
                        case 'admin':         $_SESSION['profile_id'] = $user['staff_id'] ?? $user['user_id']; $_SESSION['id_number'] = $user['license_number'] ?? ''; header("Location: admin/admin_dashboard.php"); break;
                        case 'superadmin':    $_SESSION['profile_id'] = $user['user_id']; $_SESSION['id_number'] = ''; $_SESSION['mode'] = 'superadmin'; header("Location: admin/admin_dashboard.php"); break;
                        default: header("Location: index.php");
                    }
                    exit();
                }
            }
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════
// PUBLISHED ANNOUNCEMENTS — shown as a pop-up to guests on the landing page
// ══════════════════════════════════════════════════════════════════════════
$announcements = [];
$ann_tbl = @mysqli_query($c, "SHOW TABLES LIKE 'announcements'");
if ($ann_tbl && mysqli_num_rows($ann_tbl) > 0) {
    $ann_res = mysqli_query($c, "SELECT announcement_id, title, message, created_at, updated_at
                                 FROM announcements
                                 WHERE is_published = 1
                                 ORDER BY created_at DESC
                                 LIMIT 20");
    if ($ann_res) while ($row = mysqli_fetch_assoc($ann_res)) $announcements[] = $row;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI-Care - PUP Medical Clinic</title>
    <link href="https://cdnjs.cloudflare.com/ajax/libs/bootstrap/5.3.2/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.1/font/bootstrap-icons.css">
    <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/responsive.css">
    <style>
        :root {
            --primary-color: #7f1d1d;
            --primary-light: #b91c1c;
            --primary-soft: #fef2f2;
            --primary-gradient-start: #7f1d1d;
            --primary-gradient-end: #ef4444;
            --text-dark: #1f2937;
            --text-gray: #6b7280;
            --bg-body: #f3f4f6;
            --header-height: 90px;
        }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        html { scroll-behavior: smooth; }
        section, main { scroll-margin-top: var(--header-height); }
        body { font-family: 'Poppins', sans-serif; background-color: var(--bg-body); color: var(--text-dark); padding-top: var(--header-height); }

        /* ── HEADER ── */
        .main-header { position: fixed; top: 0; left: 0; width: 100%; height: var(--header-height); z-index: 1000; background: rgba(255,255,255,0.95); backdrop-filter: blur(10px); box-shadow: 0 4px 20px -5px rgba(0,0,0,0.1); transition: all 0.3s ease; border-bottom: 1px solid rgba(0,0,0,0.05); overflow: hidden; }
        .header-container { height: 100%; display: flex; align-items: center; justify-content: space-between; }
        .logo-wrapper { display: flex; align-items: center; gap: 10px; height: 100%; max-height: 45px; width: auto !important; }
        .logo-img { max-height: 70px; width: auto; object-fit: contain; }
        .logo-img.itechcare-logo { max-height: 150px; width: auto; margin-left: 0; }
        .desktop-nav { display: flex; align-items: center; gap: 15px; height: 100%; }
        .nav-btn { border: none; background: transparent; padding: 0.5rem 1rem; padding-bottom: 0.75rem; font-size: 0.9rem; font-weight: 500; color: var(--text-gray); transition: color 0.2s ease; cursor: pointer; position: relative; text-decoration: none; }
        .nav-btn::after { content: ''; position: absolute; bottom: 0; left: 50%; transform: translateX(-50%); width: 0; height: 3px; background-color: var(--primary-color); transition: width 0.3s ease; border-radius: 2px; }
        .nav-btn:hover { color: var(--primary-color); }
        .nav-btn:hover::after { width: calc(100% - 2rem); }
        .nav-btn.active { color: var(--primary-color); font-weight: 600; }
        .nav-btn.active::after { width: calc(100% - 2rem); }

        /* ── NAV REGISTER BUTTON ── */
        .nav-register-btn {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            background: linear-gradient(135deg, var(--primary-gradient-start) 0%, var(--primary-gradient-end) 100%);
            color: white !important;
            border: none;
            border-radius: 8px;
            padding: 0.45rem 1.1rem !important;
            padding-bottom: 0.45rem !important;
            font-size: 0.88rem;
            font-weight: 600;
            text-decoration: none;
            margin-left: 6px;
            transition: all 0.3s ease;
            white-space: nowrap;
        }
        .nav-register-btn::after { display: none !important; }
        .nav-register-btn:hover {
            color: white !important;
            transform: translateY(-2px);
            box-shadow: 0 6px 18px rgba(127,29,29,0.35);
        }

        /* ── MOBILE TOGGLE BUTTON ── */
        .mobile-toggle {
            display: none;
            border: none;
            background: transparent;
            padding: 0.4rem 0.5rem;
            cursor: pointer;
            border-radius: 8px;
            transition: background 0.2s;
        }
        .mobile-toggle:hover { background: rgba(127,29,29,0.06); }
        .burger-icon {
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
            width: 26px;
            height: 20px;
            gap: 5px;
        }
        .burger-icon span {
            display: block;
            width: 26px;
            height: 2.5px;
            background: var(--primary-color);
            border-radius: 3px;
            transition: all 0.3s ease;
            transform-origin: center;
        }
        .burger-icon span:nth-child(2) { width: 18px; margin-left: auto; }

        @media (max-width: 991px) { .desktop-nav { display: none; } .mobile-toggle { display: block; } }

        /* ── MOBILE OFFCANVAS MENU ── */
        #mobileMenu {
            border-left: none !important;
            width: 300px !important;
        }
        .mobile-menu-header {
            background: linear-gradient(135deg, var(--primary-gradient-start) 0%, var(--primary-gradient-end) 100%);
            padding: 22px 24px 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .mobile-menu-brand {
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .mobile-menu-brand-icon {
            width: 36px;
            height: 36px;
            background: rgba(255,255,255,0.2);
            border-radius: 9px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1rem;
            color: white;
        }
        .mobile-menu-brand-text h6 {
            font-size: 0.88rem;
            font-weight: 700;
            color: white;
            margin: 0 0 1px;
        }
        .mobile-menu-brand-text small {
            font-size: 0.68rem;
            color: rgba(255,255,255,0.65);
        }
        .mobile-menu-close {
            background: rgba(255,255,255,0.15);
            border: none;
            width: 32px;
            height: 32px;
            border-radius: 50%;
            color: white;
            font-size: 1.1rem;
            display: flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
            transition: background 0.2s;
            flex-shrink: 0;
        }
        .mobile-menu-close:hover { background: rgba(255,255,255,0.28); }
        .mobile-nav-body {
            padding: 12px 0 24px;
            background: white;
            height: 100%;
        }
        .mobile-nav-section-label {
            font-size: 0.63rem;
            font-weight: 700;
            letter-spacing: 0.1em;
            color: var(--text-gray);
            text-transform: uppercase;
            padding: 14px 22px 6px;
        }
        .mobile-nav-link {
            display: flex;
            align-items: center;
            gap: 13px;
            padding: 13px 22px;
            text-decoration: none;
            color: var(--text-dark);
            font-size: 0.9rem;
            font-weight: 500;
            border-left: 3px solid transparent;
            transition: all 0.2s ease;
            cursor: pointer;
            background: none;
            border-top: none;
            border-right: none;
            border-bottom: none;
            width: 100%;
            font-family: 'Poppins', sans-serif;
            text-align: left;
        }
        .mobile-nav-link:hover, .mobile-nav-link.active {
            background: var(--primary-soft);
            color: var(--primary-color);
            border-left-color: var(--primary-color);
        }
        .mobile-nav-link-icon {
            width: 34px;
            height: 34px;
            background: #f3f4f6;
            border-radius: 9px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 0.95rem;
            color: var(--text-gray);
            flex-shrink: 0;
            transition: all 0.2s;
        }
        .mobile-nav-link:hover .mobile-nav-link-icon,
        .mobile-nav-link.active .mobile-nav-link-icon {
            background: rgba(127,29,29,0.12);
            color: var(--primary-color);
        }
        .mobile-nav-divider {
            height: 1px;
            background: #f3f4f6;
            margin: 8px 20px;
        }

        /* ── MOBILE REGISTER BUTTON ── */
        .mobile-register-link {
            display: flex;
            align-items: center;
            gap: 13px;
            padding: 13px 22px;
            text-decoration: none;
            font-size: 0.9rem;
            font-weight: 600;
            color: var(--primary-color);
            border-left: 3px solid transparent;
            transition: all 0.2s ease;
        }
        .mobile-register-link:hover {
            background: var(--primary-soft);
            border-left-color: var(--primary-color);
            color: var(--primary-color);
        }
        .mobile-register-link .mobile-nav-link-icon {
            background: #fef2f2;
            color: var(--primary-color);
        }
        .mobile-register-link:hover .mobile-nav-link-icon {
            background: rgba(127,29,29,0.15);
            color: var(--primary-color);
        }

        /* ── HERO ── */
        .hero-section { padding: 60px 0; min-height: calc(100vh - var(--header-height)); display: flex; align-items: center; }
        .hero-slider { position: relative; width: 100%; height: 600px; border-radius: 15px; overflow: hidden; }
        .hero-slides { display: flex; transition: transform 0.5s ease; height: 100%; }
        .hero-slides img { min-width: 100%; height: 100%; object-fit: cover; }
        .hero-controls { position: absolute; top: 50%; transform: translateY(-50%); width: 100%; display: flex; justify-content: space-between; padding: 0 15px; z-index: 10; pointer-events: none; }
        .hero-controls span { background: rgba(255,255,255,0.9); width: 45px; height: 45px; display: flex; align-items: center; justify-content: center; border-radius: 50%; cursor: pointer; font-weight: bold; font-size: 1.3rem; color: var(--primary-color); transition: all 0.3s; pointer-events: all; box-shadow: 0 4px 15px rgba(0,0,0,0.2); user-select: none; }
        .hero-controls span:hover { background: white; transform: scale(1.1); }
        .hero-dots { position: absolute; bottom: 25px; left: 50%; transform: translateX(-50%); display: flex; gap: 10px; z-index: 10; }
        .hero-dots span { width: 12px; height: 12px; border-radius: 50%; background: rgba(255,255,255,0.5); cursor: pointer; transition: all 0.3s; }
        .hero-dots span.active { background: white; }
        .hero-dots span:hover { background: rgba(255,255,255,0.8); }

        /* ── LOGIN CARD ── */
        .login-card { background: white; border-radius: 20px; padding: 40px; box-shadow: 0 10px 40px rgba(0,0,0,0.1); }
        .login-card h2 { color: var(--primary-color); font-weight: 700; margin-bottom: 10px; }
        .form-label { font-weight: 500; color: var(--text-dark); margin-bottom: 8px; }
        .form-control { padding: 12px 16px; border: 2px solid #e5e7eb; border-radius: 10px; transition: all 0.3s; }
        .form-control:focus { border-color: var(--primary-color); box-shadow: 0 0 0 3px var(--primary-soft); }
        .btn-login { background: linear-gradient(135deg, var(--primary-gradient-start) 0%, var(--primary-gradient-end) 100%); color: white; padding: 14px; border: none; border-radius: 10px; font-weight: 600; transition: all 0.3s; }
        .btn-login:hover { transform: translateY(-2px); box-shadow: 0 10px 25px rgba(127,29,29,0.3); color: white; }

        /* ── REGISTER BUTTON in card ── */
        .btn-register {
            display: block;
            width: 100%;
            background: white;
            color: var(--primary-color);
            border: 2px solid var(--primary-color);
            border-radius: 10px;
            padding: 12px;
            font-weight: 600;
            font-size: 0.92rem;
            font-family: 'Poppins', sans-serif;
            text-align: center;
            text-decoration: none;
            transition: all 0.3s;
            margin-top: 10px;
        }
        .btn-register:hover {
            background: var(--primary-soft);
            color: var(--primary-color);
            transform: translateY(-2px);
            box-shadow: 0 6px 18px rgba(127,29,29,0.15);
        }

        /* Password field wrapper */
        .pw-field-wrap { position: relative; }
        .pw-field-wrap .form-control { padding-right: 46px; }
        .pw-toggle-eye { position: absolute; right: 14px; top: 50%; transform: translateY(-50%); background: none; border: none; color: var(--text-gray); cursor: pointer; font-size: 1rem; padding: 0; line-height: 1; transition: color 0.2s; }
        .pw-toggle-eye:hover { color: var(--primary-color); }

        /* ── ABOUT ── */
        .about-section { padding: 80px 0; background: white; }
        .about-header { text-align: center; margin-bottom: 60px; }
        .about-header h2 { font-size: 2.5rem; font-weight: 700; color: var(--primary-color); margin-bottom: 20px; }
        .about-header h3 { font-size: 1.8rem; font-weight: 600; color: var(--text-dark); margin-bottom: 20px; }
        .about-header p { color: var(--text-gray); font-size: 1.1rem; max-width: 800px; margin: 0 auto; line-height: 1.8; }
        .btn-yellow { background: #fbbf24; color: var(--text-dark); padding: 12px 30px; border: none; border-radius: 10px; font-weight: 600; transition: all 0.3s; margin-top: 20px; cursor: pointer; font-family: 'Poppins', sans-serif; font-size: 1rem; }
        .btn-yellow:hover { background: #f59e0b; transform: translateY(-2px); box-shadow: 0 10px 25px rgba(251,191,36,0.3); }

        /* ── VALUES ── */
        .values-section { padding: 60px 0; }
        .value-card { background: white; border-radius: 15px; padding: 30px; height: 100%; border-left: 4px solid var(--primary-color); box-shadow: 0 5px 20px rgba(0,0,0,0.08); transition: all 0.3s; }
        .value-card:hover { transform: translateY(-5px); box-shadow: 0 15px 40px rgba(0,0,0,0.12); }
        .value-icon { color: var(--primary-color); font-size: 2rem; margin-bottom: 15px; }
        .value-card h4 { color: var(--primary-color); font-weight: 700; margin-bottom: 15px; display: flex; align-items: center; gap: 10px; }
        .value-card p { color: var(--text-gray); line-height: 1.7; margin: 0 0 8px; }

        /* ── FORMS ── */
        .forms-section { padding: 80px 0; background: white; }
        .form-card { background: white; border-radius: 15px; padding: 30px; border: 2px solid #e5e7eb; transition: all 0.3s; height: 100%; }
        .form-card:hover { border-color: var(--primary-color); box-shadow: 0 10px 30px rgba(127,29,29,0.1); }
        .form-card h4 { font-weight: 700; color: var(--text-dark); margin-bottom: 15px; }
        .form-card p { color: var(--text-gray); margin-bottom: 20px; line-height: 1.6; }
        .btn-download { background: #fbbf24; color: var(--text-dark); padding: 10px 20px; border: none; border-radius: 8px; font-weight: 600; transition: all 0.3s; text-decoration: none; display: inline-block; }
        .btn-download:hover { background: #f59e0b; transform: translateY(-2px); color: var(--text-dark); }
        .form-meta { font-size: 0.85rem; color: var(--text-gray); margin-top: 10px; }
        .form-badge { display: inline-flex; align-items: center; gap: 5px; background: var(--primary-soft); color: var(--primary-color); font-size: 0.72rem; font-weight: 600; padding: 3px 10px; border-radius: 20px; margin-bottom: 12px; }

        /* ── FAQ ── */
        .faq-section { padding: 60px 0; background: var(--bg-body); }
        .section-title { text-align: center; margin-bottom: 40px; }
        .section-title h2 { font-size: 2.5rem; font-weight: 700; color: var(--primary-color); margin-bottom: 15px; }
        .section-title p { color: var(--text-gray); font-size: 1.1rem; }
        .faq-search-row { display: flex; gap: 10px; margin-bottom: 1rem; flex-wrap: wrap; }
        #faq-search { flex: 1; min-width: 200px; padding: 11px 16px; border: 2px solid #e5e7eb; border-radius: 10px; font-family: 'Poppins', sans-serif; font-size: 14px; color: var(--text-dark); background: white; transition: border-color .25s, box-shadow .25s; outline: none; }
        #faq-search:focus { border-color: var(--primary-color); box-shadow: 0 0 0 3px var(--primary-soft); }
        .faq-cats { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 1.5rem; }
        .cat-btn { padding: 6px 16px; border-radius: 20px; border: 2px solid #e5e7eb; background: white; color: var(--text-gray); font-family: 'Poppins', sans-serif; font-size: 13px; font-weight: 500; cursor: pointer; transition: all .2s; }
        .cat-btn.active, .cat-btn:hover { background: var(--primary-color); color: white; border-color: var(--primary-color); }
        .faq-list { display: flex; flex-direction: column; gap: 10px; margin-bottom: 2rem; }
        .faq-item { background: white; border-radius: 12px; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,0.06); border: 1.5px solid #e5e7eb; transition: border-color .2s, box-shadow .2s; }
        .faq-item:hover { border-color: #fca5a5; box-shadow: 0 5px 20px rgba(127,29,29,0.08); }
        .faq-q-btn { width: 100%; background: none; border: none; padding: 18px 22px; text-align: left; cursor: pointer; display: flex; justify-content: space-between; align-items: center; gap: 14px; font-family: 'Poppins', sans-serif; font-size: 15px; font-weight: 600; color: var(--text-dark); transition: background .15s, color .15s; }
        .faq-q-btn:hover { background: var(--primary-soft); color: var(--primary-color); }
        .faq-q-btn.open { background: var(--primary-soft); color: var(--primary-color); }
        .faq-chevron { width: 20px; height: 20px; flex-shrink: 0; transition: transform .25s; color: var(--text-gray); }
        .faq-q-btn.open .faq-chevron { transform: rotate(180deg); color: var(--primary-color); }
        .faq-answer-wrap { max-height: 0; overflow: hidden; transition: max-height .3s ease, padding .25s; }
        .faq-answer-wrap.open { max-height: 400px; padding-bottom: 4px; }
        .faq-answer-inner { padding: 0 22px 18px; font-size: 14px; line-height: 1.75; color: var(--text-gray); border-top: 1px solid #fecaca; padding-top: 14px; }
        mark { background: #fef08a; color: inherit; border-radius: 2px; padding: 0 2px; }
        .faq-no-results { text-align: center; padding: 2.5rem; color: var(--text-gray); font-size: 14px; display: none; }

        /* ── CONTACT ── */
        .contact-section {
            background: linear-gradient(135deg, #111827 0%, #1f2937 60%, #2d1515 100%);
            padding: 60px 0 0;
            color: white;
            position: relative;
            overflow: hidden;
        }
        .contact-section::before {
            content: '';
            position: absolute;
            top: -80px; right: -80px;
            width: 300px; height: 300px;
            background: radial-gradient(circle, rgba(127,29,29,0.18) 0%, transparent 70%);
            border-radius: 50%;
            pointer-events: none;
        }
        .contact-section::after {
            content: '';
            position: absolute;
            bottom: 60px; left: -60px;
            width: 200px; height: 200px;
            background: radial-gradient(circle, rgba(239,68,68,0.1) 0%, transparent 70%);
            border-radius: 50%;
            pointer-events: none;
        }
        .contact-header { text-align: center; margin-bottom: 40px; }
        .contact-header h2 { font-size: 2rem; font-weight: 700; color: #fff; margin-bottom: 8px; }
        .contact-header p  { color: rgba(255,255,255,0.55); font-size: 0.95rem; }

        .contact-grid-2 {
            display: grid;
            grid-template-columns: 1fr 1.1fr;
            gap: 28px;
            margin-bottom: 40px;
            align-items: start;
        }
        @media (max-width: 991px) { .contact-grid-2 { grid-template-columns: 1fr; } }

        .contact-info-col { display: flex; flex-direction: column; gap: 16px; }

        .contact-card {
            background: rgba(255,255,255,0.05);
            border: 1px solid rgba(255,255,255,0.08);
            border-radius: 16px;
            padding: 24px 26px;
            backdrop-filter: blur(6px);
            transition: background 0.3s, border-color 0.3s;
        }
        .contact-card:hover {
            background: rgba(255,255,255,0.08);
            border-color: rgba(239,68,68,0.3);
        }
        .contact-card h4 {
            font-size: 0.9rem; font-weight: 700;
            color: #fff; margin-bottom: 14px;
            padding-bottom: 10px;
            border-bottom: 1px solid rgba(255,255,255,0.1);
            display: flex; align-items: center; gap: 8px;
        }
        .contact-item {
            display: flex; align-items: flex-start; gap: 11px;
            margin-bottom: 12px;
        }
        .contact-item:last-child { margin-bottom: 0; }
        .contact-item-icon {
            width: 32px; height: 32px; flex-shrink: 0;
            background: rgba(255,255,255,0.07);
            border-radius: 8px;
            display: flex; align-items: center; justify-content: center;
            font-size: 0.82rem; color: #fca5a5;
        }
        .contact-item-body { flex: 1; min-width: 0; }
        .contact-item-label { font-size: 0.67rem; font-weight: 600; color: rgba(255,255,255,0.4); text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 2px; }
        .contact-item-value { font-size: 0.86rem; color: #f1f5f9; font-weight: 500; line-height: 1.4; }
        .contact-item-value a { color: #fca5a5; text-decoration: none; transition: color 0.2s; }
        .contact-item-value a:hover { color: #fff; }
        .emergency-badge { display: inline-flex; align-items: center; gap: 4px; background: rgba(239,68,68,0.2); border: 1px solid rgba(239,68,68,0.4); color: #fca5a5; font-size: 0.7rem; font-weight: 700; padding: 2px 7px; border-radius: 20px; margin-left: 6px; }

        .fb-link-item {
            display: flex; align-items: center; gap: 10px;
            padding: 12px 14px;
            border-radius: 10px;
            background: rgba(24,119,242,0.1);
            border: 1px solid rgba(24,119,242,0.25);
            text-decoration: none;
            transition: background 0.2s, border-color 0.2s, transform 0.2s;
        }
        .fb-link-item:hover { background: rgba(24,119,242,0.18); border-color: rgba(24,119,242,0.45); transform: translateY(-2px); }
        .fb-link-icon { width: 36px; height: 36px; border-radius: 9px; background: rgba(24,119,242,0.22); display: flex; align-items: center; justify-content: center; font-size: 1.1rem; color: #60a5fa; flex-shrink: 0; }
        .fb-link-name { font-size: 0.85rem; font-weight: 600; color: #e2e8f0; }
        .fb-link-handle { font-size: 0.72rem; color: rgba(255,255,255,0.4); }

        .contact-form-card {
            background: rgba(255,255,255,0.05);
            border: 1px solid rgba(255,255,255,0.08);
            border-radius: 16px;
            padding: 30px;
            backdrop-filter: blur(6px);
        }
        .contact-form-card h4 {
            font-size: 1rem; font-weight: 700; color: #fff;
            margin-bottom: 6px;
        }
        .contact-form-card p { font-size: 0.82rem; color: rgba(255,255,255,0.5); margin-bottom: 20px; }
        .cf-label { font-size: 0.78rem; font-weight: 600; color: rgba(255,255,255,0.65); display: block; margin-bottom: 5px; }
        .cf-input {
            width: 100%; padding: 11px 14px;
            background: rgba(255,255,255,0.07);
            border: 1.5px solid rgba(255,255,255,0.12);
            border-radius: 9px;
            color: #f1f5f9; font-family: 'Poppins', sans-serif;
            font-size: 0.86rem;
            transition: border-color 0.25s, background 0.25s;
            outline: none;
            margin-bottom: 14px;
        }
        .cf-input::placeholder { color: rgba(255,255,255,0.28); }
        .cf-input:focus { border-color: rgba(239,68,68,0.55); background: rgba(255,255,255,0.09); }
        .cf-input:focus::placeholder { color: rgba(255,255,255,0.18); }
        textarea.cf-input { resize: vertical; min-height: 96px; }
        .cf-row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
        @media (max-width: 500px) { .cf-row { grid-template-columns: 1fr; } }
        .cf-submit {
            width: 100%;
            background: linear-gradient(135deg, #7f1d1d 0%, #ef4444 100%);
            color: white; border: none; border-radius: 9px;
            padding: 12px 20px; font-size: 0.88rem; font-weight: 600;
            font-family: 'Poppins', sans-serif;
            cursor: pointer; transition: all 0.3s;
            display: flex; align-items: center; justify-content: center; gap: 8px;
        }
        .cf-submit:hover:not(:disabled) { transform: translateY(-2px); box-shadow: 0 8px 22px rgba(127,29,29,0.35); }
        .cf-success {
            display: none; text-align: center; padding: 20px 0 8px;
            font-size: 0.88rem; color: #86efac;
        }
        .cf-success i { font-size: 2rem; display: block; margin-bottom: 8px; }
        .cf-input option {
            background: #1e2937;
            color: #f1f5f9;
        }
        .cf-input option:disabled {
            color: rgba(255,255,255,0.35);
        }
        .cf-input.cf-valid   { border-color: #22c55e !important; }
        .cf-input.cf-invalid { border-color: #f87171 !important; }
        .cf-field-hint {
            font-size: 0.7rem;
            margin-top: -10px;
            margin-bottom: 10px;
            font-weight: 500;
            min-height: 16px;
            line-height: 1.4;
        }
        .cf-field-hint.ok  { color: #86efac; }
        .cf-field-hint.err { color: #fca5a5; }
        .cf-char-count {
            text-align: right;
            font-size: 0.68rem;
            color: rgba(255,255,255,0.35);
            margin-top: -8px;
            margin-bottom: 10px;
        }
        .cf-submit:disabled {
            opacity: 0.5;
            cursor: not-allowed;
            transform: none !important;
            box-shadow: none !important;
        }

        .contact-footer-bar {
            background: rgba(0,0,0,0.3);
            border-top: 1px solid rgba(255,255,255,0.07);
            padding: 16px 0;
            text-align: center;
            font-size: 0.82rem;
            color: rgba(255,255,255,0.4);
            position: relative; z-index: 1;
            margin-top: 40px;
        }

        /* ══════════════════════════════════════════════════════════════════
           SHARED MODAL BASE
        ══════════════════════════════════════════════════════════════════ */
        .modal-overlay {
            display: none;
            position: fixed;
            inset: 0;
            background: rgba(0,0,0,0.55);
            backdrop-filter: blur(4px);
            z-index: 9999;
            align-items: center;
            justify-content: center;
            padding: 20px;
        }
        .modal-overlay.show { display: flex; }
        
        

        /* ══════════════════════════════════════════════════════════════════
           FORGOT PASSWORD MODAL
        ══════════════════════════════════════════════════════════════════ */
        .fp-modal {
            background: white; border-radius: 24px; padding: 40px 36px 32px;
            width: 100%; max-width: 440px; position: relative;
            box-shadow: 0 25px 70px rgba(0,0,0,0.22);
            animation: modalSlide .3s ease; overflow: hidden;
        }
        .fp-modal::before { content: ''; position: absolute; top: 0; left: 0; right: 0; height: 4px; background: linear-gradient(90deg,#7f1d1d,#ef4444); }
        @keyframes modalSlide { from{opacity:0;transform:translateY(28px)} to{opacity:1;transform:translateY(0)} }
        .fp-close { position: absolute; top: 14px; right: 14px; background: #f3f4f6; border: none; width: 30px; height: 30px; border-radius: 50%; font-size: .95rem; color: var(--text-gray); cursor: pointer; display: flex; align-items: center; justify-content: center; transition: all .2s; }
        .fp-close:hover { background: #e5e7eb; color: var(--text-dark); }
        .fp-brand { text-align: center; margin-bottom: 20px; }
        .fp-icon { width: 54px; height: 54px; background: linear-gradient(135deg,#7f1d1d,#ef4444); border-radius: 14px; display: inline-flex; align-items: center; justify-content: center; font-size: 1.5rem; color: white; margin-bottom: 10px; box-shadow: 0 6px 18px rgba(127,29,29,.3); }
        .fp-brand h2 { font-size: 1.2rem; font-weight: 700; color: var(--text-dark); margin-bottom: 3px; }
        .fp-brand p  { font-size: .8rem; color: var(--text-gray); margin: 0; }
        .fp-stepper { display: flex; align-items: center; justify-content: center; margin-bottom: 22px; }
        .fp-step { display: flex; flex-direction: column; align-items: center; gap: 5px; }
        .fp-snum { width: 30px; height: 30px; border-radius: 50%; border: 2px solid #e5e7eb; background: white; display: flex; align-items: center; justify-content: center; font-size: .78rem; font-weight: 700; color: var(--text-gray); transition: all .35s; }
        .fp-snum.active { background: linear-gradient(135deg,#7f1d1d,#ef4444); border-color: #ef4444; color: white; box-shadow: 0 3px 10px rgba(127,29,29,.35); }
        .fp-snum.done   { background: #dcfce7; border-color: #16a34a; color: #16a34a; }
        .fp-stxt { font-size: .62rem; font-weight: 500; color: var(--text-gray); white-space: nowrap; }
        .fp-stxt.active { color: var(--primary-color); font-weight: 700; }
        .fp-line { flex: 1; height: 2px; background: #e5e7eb; margin: 0 5px; margin-bottom: 18px; min-width: 26px; transition: background .35s; }
        .fp-line.done { background: #b91c1c; }
        .fp-panel { display: none; }
        .fp-panel.active { display: block; }
        .fp-alert { border-radius: 9px; padding: 10px 13px; font-size: .81rem; margin-bottom: 14px; display: flex; align-items: flex-start; gap: 8px; }
        .fp-alert.ok  { background: #dcfce7; color: #166534; border: 1px solid #bbf7d0; }
        .fp-alert.err { background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; }
        .fp-alert.hidden { display: none; }
        .fp-label { font-size: .82rem; font-weight: 600; color: var(--text-dark); display: block; margin-bottom: 6px; }
        .fp-input { width: 100%; padding: 11px 14px; border: 2px solid #e5e7eb; border-radius: 10px; font-size: .88rem; font-family: 'Poppins',sans-serif; transition: all .25s; outline: none; }
        .fp-input:focus  { border-color: var(--primary-color); box-shadow: 0 0 0 3px var(--primary-soft); }
        .fp-input.valid  { border-color: #16a34a; }
        .fp-input.invalid{ border-color: #ef4444; }
        .fp-hint { font-size: .73rem; margin-top: 5px; min-height: 16px; font-weight: 500; }
        .fp-hint.ok  { color: #16a34a; }
        .fp-hint.err { color: #ef4444; }
        .fp-badge { display: inline-flex; align-items: center; gap: 5px; background: var(--primary-soft); color: var(--primary-color); padding: 4px 10px; border-radius: 20px; font-size: .78rem; font-weight: 600; margin-top: 6px; word-break: break-all; }
        .fp-otp-row { display: flex; gap: 8px; justify-content: center; margin: 6px 0 12px; }
        .fp-otp-box { width: 48px; height: 56px; text-align: center; font-size: 1.35rem; font-weight: 700; border: 2px solid #e5e7eb; border-radius: 10px; color: var(--text-dark); font-family: 'Poppins',sans-serif; transition: all .2s; caret-color: var(--primary-color); outline: none; }
        .fp-otp-box:focus  { border-color: var(--primary-color); box-shadow: 0 0 0 3px var(--primary-soft); }
        .fp-otp-box.filled { border-color: var(--primary-color); background: var(--primary-soft); }
        .fp-otp-box.shake  { border-color: #ef4444; background: #fef2f2; animation: fpShake .4s ease; }
        @keyframes fpShake { 0%,100%{transform:translateX(0)} 25%{transform:translateX(-5px)} 75%{transform:translateX(5px)} }
        .fp-resend { text-align: center; margin-top: 10px; font-size: .79rem; color: var(--text-gray); }
        .fp-rbtn { background: none; border: none; color: var(--primary-color); font-weight: 700; font-size: .79rem; font-family: 'Poppins',sans-serif; cursor: pointer; padding: 0; }
        .fp-rbtn:disabled { color: var(--text-gray); cursor: not-allowed; opacity: .5; }
        .fp-pw-wrap { position: relative; }
        .fp-pw-eye { position: absolute; right: 12px; top: 50%; transform: translateY(-50%); background: none; border: none; color: var(--text-gray); cursor: pointer; font-size: .92rem; padding: 0; }
        .fp-bar { height: 4px; border-radius: 4px; background: #e5e7eb; margin-top: 7px; overflow: hidden; }
        .fp-bar-fill { height: 100%; border-radius: 4px; transition: width .3s, background .3s; }
        .fp-bar-lbl  { font-size: .7rem; font-weight: 600; margin-top: 4px; }
        .fp-match    { font-size: .7rem; font-weight: 600; margin-top: 5px; }
        .fp-btn { background: linear-gradient(135deg,#7f1d1d 0%,#ef4444 100%); color: white; border: none; border-radius: 10px; padding: 12px; font-size: .9rem; font-weight: 600; width: 100%; font-family: 'Poppins',sans-serif; cursor: pointer; transition: all .3s; margin-top: 6px; display: flex; align-items: center; justify-content: center; gap: 8px; }
        .fp-btn:hover:not(:disabled) { transform: translateY(-2px); box-shadow: 0 8px 22px rgba(127,29,29,.3); }
        .fp-btn:disabled { opacity: .45; cursor: not-allowed; transform: none !important; box-shadow: none !important; }
        .fp-spinner { width: 16px; height: 16px; border: 2px solid rgba(255,255,255,.4); border-top-color: white; border-radius: 50%; animation: spin .7s linear infinite; display: none; }
        .fp-btn.loading .fp-spinner { display: inline-block; }
        .fp-btn.loading .fp-lbl { display: none; }
        @keyframes spin { to{transform:rotate(360deg)} }
        .fp-done { text-align: center; padding: 8px 0 4px; }
        .fp-done-icon { width: 68px; height: 68px; background: #dcfce7; border-radius: 50%; display: inline-flex; align-items: center; justify-content: center; font-size: 2rem; color: #16a34a; margin-bottom: 14px; }
        .fp-done h3 { font-size: 1.15rem; font-weight: 700; color: var(--text-dark); margin-bottom: 8px; }
        .fp-done p  { color: var(--text-gray); font-size: .83rem; margin-bottom: 20px; }
        @media (max-width:480px) { .fp-modal { padding: 32px 18px 24px; } .fp-otp-box { width: 40px; height: 50px; font-size: 1.1rem; } }

        /* ══════════════════════════════════════════════════════════════════
           ABOUT US MODAL
        ══════════════════════════════════════════════════════════════════ */
        .ab-modal { background: white; border-radius: 24px; width: 100%; max-width: 820px; max-height: 90vh; overflow: hidden; position: relative; display: flex; flex-direction: column; box-shadow: 0 25px 70px rgba(0,0,0,0.22); animation: modalSlide .3s ease; }
        .ab-header { background: linear-gradient(135deg, var(--primary-gradient-start) 0%, var(--primary-gradient-end) 100%); color: white; padding: 28px 36px 0; flex-shrink: 0; }
        .ab-header-top { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 18px; }
        .ab-close { background: rgba(255,255,255,0.18); border: none; width: 32px; height: 32px; border-radius: 50%; color: white; font-size: 1rem; cursor: pointer; display: flex; align-items: center; justify-content: center; transition: background .2s; flex-shrink: 0; }
        .ab-close:hover { background: rgba(255,255,255,0.3); }
        .ab-brand-icon { width: 54px; height: 54px; background: rgba(255,255,255,0.2); border-radius: 14px; display: inline-flex; align-items: center; justify-content: center; font-size: 1.5rem; margin-bottom: 10px; box-shadow: 0 6px 18px rgba(0,0,0,0.15); }
        .ab-header h2 { font-size: 1.25rem; font-weight: 700; margin: 0 0 3px; }
        .ab-header p  { font-size: .82rem; opacity: .82; margin: 0; }
        .ab-tabs { display: flex; padding: 0 36px; gap: 0; overflow-x: auto; -webkit-overflow-scrolling: touch; }
        .ab-tabs::-webkit-scrollbar { display: none; }
        .ab-tab { background: none; border: none; color: rgba(255,255,255,.65); font-family: 'Poppins', sans-serif; font-size: .85rem; font-weight: 500; padding: 10px 18px 14px; cursor: pointer; white-space: nowrap; position: relative; transition: color .2s; }
        .ab-tab::after { content: ''; position: absolute; bottom: 0; left: 18px; right: 18px; height: 3px; background: white; border-radius: 2px 2px 0 0; transform: scaleX(0); transition: transform .25s ease; }
        .ab-tab:hover { color: rgba(255,255,255,.9); }
        .ab-tab.active { color: white; font-weight: 600; }
        .ab-tab.active::after { transform: scaleX(1); }
        .ab-body { overflow-y: auto; flex: 1; padding: 28px 36px; background: var(--bg-body); }
        .ab-panel { display: none; }
        .ab-panel.active { display: block; }
        .ab-card { background: white; border-radius: 15px; padding: 24px 26px; border-left: 4px solid var(--primary-color); box-shadow: 0 5px 20px rgba(0,0,0,0.08); margin-bottom: 16px; transition: transform .3s, box-shadow .3s; }
        .ab-card:hover { transform: translateY(-3px); box-shadow: 0 15px 40px rgba(0,0,0,0.12); }
        .ab-card-head { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
        .ab-card-icon { width: 40px; height: 40px; background: linear-gradient(135deg, var(--primary-gradient-start), var(--primary-gradient-end)); border-radius: 10px; display: flex; align-items: center; justify-content: center; font-size: 1.1rem; color: white; flex-shrink: 0; box-shadow: 0 4px 12px rgba(127,29,29,.3); }
        .ab-card-head h4 { font-size: 1rem; font-weight: 700; color: var(--primary-color); margin: 0; }
        .ab-card p { color: var(--text-gray); line-height: 1.75; margin: 0 0 8px; font-size: .9rem; }
        .ab-card p:last-child { margin-bottom: 0; }
        .ab-stats { display: grid; grid-template-columns: repeat(3, minmax(0,1fr)); gap: 12px; margin-bottom: 20px; }
        .ab-stat { background: white; border-radius: 12px; padding: 18px 14px; text-align: center; box-shadow: 0 5px 20px rgba(0,0,0,0.08); border-top: 3px solid var(--primary-color); }
        .ab-stat-num { font-size: 1.6rem; font-weight: 700; color: var(--primary-color); line-height: 1; }
        .ab-stat-lbl { font-size: .72rem; color: var(--text-gray); margin-top: 5px; line-height: 1.4; }
        .ab-services-grid { display: grid; grid-template-columns: repeat(2, minmax(0,1fr)); gap: 12px; }
        .ab-svc { background: white; border-radius: 12px; padding: 16px; display: flex; gap: 12px; align-items: flex-start; box-shadow: 0 2px 10px rgba(0,0,0,0.06); border: 1.5px solid #e5e7eb; transition: border-color .25s, box-shadow .25s, transform .25s; }
        .ab-svc:hover { border-color: var(--primary-color); box-shadow: 0 6px 20px rgba(127,29,29,.12); transform: translateY(-2px); }
        .ab-svc-icon { width: 38px; height: 38px; border-radius: 10px; background: var(--primary-soft); display: flex; align-items: center; justify-content: center; font-size: 1rem; color: var(--primary-color); flex-shrink: 0; }
        .ab-svc-name { font-size: .82rem; font-weight: 600; color: var(--text-dark); margin-bottom: 3px; }
        .ab-svc-desc { font-size: .75rem; color: var(--text-gray); line-height: 1.5; }
        .ab-timeline { position: relative; padding-left: 28px; }
        .ab-timeline::before { content: ''; position: absolute; left: 9px; top: 8px; bottom: 0; width: 2px; background: #fca5a5; border-radius: 2px; }
        .ab-tl-item { position: relative; margin-bottom: 26px; }
        .ab-tl-dot { position: absolute; left: -23px; top: 5px; width: 18px; height: 18px; border-radius: 50%; background: var(--primary-color); border: 3px solid white; box-shadow: 0 0 0 2px #fca5a5; }
        .ab-tl-year { font-size: .72rem; font-weight: 700; color: var(--primary-light); margin-bottom: 3px; text-transform: uppercase; letter-spacing: .05em; }
        .ab-tl-event { font-size: .9rem; font-weight: 700; color: var(--text-dark); margin-bottom: 4px; }
        .ab-tl-desc  { font-size: .8rem; color: var(--text-gray); line-height: 1.65; }
        .ab-dir-group { border-radius: 12px; overflow: hidden; margin-bottom: 16px; box-shadow: 0 3px 12px rgba(0,0,0,0.08); }
        .ab-dir-group-head { color: white; font-size: .78rem; font-weight: 700; padding: 10px 16px; letter-spacing: .04em; text-transform: uppercase; }
        .ab-dir-row { display: flex; align-items: center; gap: 12px; padding: 12px 16px; background: white; border-bottom: 1px solid #f3f4f6; transition: background .15s; }
        .ab-dir-row:last-child { border-bottom: none; }
        .ab-dir-row:hover { background: #fafafa; }
        .ab-dir-row--chief { background: #fffbeb; }
        .ab-dir-avatar { width: 38px; height: 38px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: .72rem; font-weight: 700; color: white; flex-shrink: 0; letter-spacing: .02em; }
        .ab-dir-info { flex: 1; min-width: 0; }
        .ab-dir-name { font-size: .84rem; font-weight: 600; color: var(--text-dark); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .ab-dir-pos  { font-size: .73rem; color: var(--text-gray); margin-top: 1px; }
        .ab-dir-badge { font-size: .68rem; font-weight: 700; padding: 3px 9px; border-radius: 20px; white-space: nowrap; flex-shrink: 0; }
        @media (max-width: 600px) { .ab-modal { border-radius: 18px; } .ab-header, .ab-tabs { padding-left: 20px; padding-right: 20px; } .ab-body { padding: 20px; } .ab-services-grid { grid-template-columns: 1fr; } .ab-stats { grid-template-columns: repeat(3, minmax(0,1fr)); } }

        /* ══════════════════════════════════════════════════════════════════
           ANNOUNCEMENT POP-UP (landing page)
        ══════════════════════════════════════════════════════════════════ */
        .an-modal {
            background: #fff; border-radius: 22px; width: 100%; max-width: 480px;
            position: relative; overflow: hidden;
            box-shadow: 0 25px 70px rgba(0,0,0,0.25);
            animation: modalSlide .3s ease;
            display: flex; flex-direction: column; max-height: 88vh;
        }
        .an-head {
            background: linear-gradient(135deg, var(--primary-gradient-start), var(--primary-gradient-end));
            color: #fff; padding: 26px 28px 22px; position: relative;
        }
        .an-head .an-close {
            position: absolute; top: 14px; right: 14px;
            background: rgba(255,255,255,0.18); border: none;
            width: 32px; height: 32px; border-radius: 50%;
            color: #fff; font-size: 1rem; cursor: pointer;
            display: flex; align-items: center; justify-content: center;
            transition: background .2s;
        }
        .an-head .an-close:hover { background: rgba(255,255,255,0.32); }
        .an-icon {
            width: 52px; height: 52px; border-radius: 14px;
            background: rgba(255,255,255,0.18);
            display: inline-flex; align-items: center; justify-content: center;
            font-size: 1.5rem; margin-bottom: 12px;
        }
        .an-eyebrow { font-size: .7rem; font-weight: 600; text-transform: uppercase; letter-spacing: .08em; opacity: .85; }
        .an-title { font-size: 1.3rem; font-weight: 700; margin: 2px 0 0; line-height: 1.3; }
        .an-body { padding: 22px 28px; overflow-y: auto; }
        .an-date { font-size: .76rem; color: var(--text-gray); margin-bottom: 12px; display: flex; align-items: center; gap: 6px; }
        .an-message { font-size: .92rem; color: var(--text-dark); line-height: 1.7; white-space: pre-wrap; word-break: break-word; }
        .an-foot { padding: 0 28px 24px; display: flex; align-items: center; justify-content: space-between; gap: 12px; }
        .an-count { font-size: .78rem; color: var(--text-gray); font-weight: 500; }
        .an-btn {
            background: linear-gradient(135deg, var(--primary-gradient-start), var(--primary-gradient-end));
            color: #fff; border: none; padding: 10px 22px; border-radius: 50px;
            font-size: .86rem; font-weight: 600; cursor: pointer;
            font-family: 'Poppins', sans-serif; transition: opacity .2s;
            display: inline-flex; align-items: center; gap: 7px;
        }
        .an-btn:hover { opacity: .9; }
        @media (max-width: 480px) { .an-modal { border-radius: 16px; } .an-head { padding: 22px 20px 18px; } .an-body, .an-foot { padding-left: 20px; padding-right: 20px; } }
    </style>
</head>
<body>

<!-- ═══════════════════════════════════════════════════════
     FORGOT PASSWORD MODAL
═══════════════════════════════════════════════════════ -->
<div class="modal-overlay" id="fpOverlay" role="dialog" aria-modal="true" aria-label="Password Recovery">
  <div class="fp-modal">
    <button class="fp-close" id="fpClose" aria-label="Close"><i class="bi bi-x"></i></button>
    <div class="fp-brand">
      <div class="fp-icon"><i class="bi bi-shield-lock"></i></div>
      <h2>Password Recovery</h2>
      <p>PUP AI-Care Medical Portal</p>
    </div>
    <div class="fp-alert hidden" id="fpAlert">
      <i class="bi bi-info-circle flex-shrink-0" id="fpAlertIcon"></i>
      <span id="fpAlertTxt"></span>
    </div>
    <div class="fp-stepper" id="fpStepper">
      <div class="fp-step"><div class="fp-snum active" id="fpS1">1</div><span class="fp-stxt active" id="fpT1">Email</span></div>
      <div class="fp-line" id="fpL1"></div>
      <div class="fp-step"><div class="fp-snum" id="fpS2">2</div><span class="fp-stxt" id="fpT2">Verify OTP</span></div>
      <div class="fp-line" id="fpL2"></div>
      <div class="fp-step"><div class="fp-snum" id="fpS3">3</div><span class="fp-stxt" id="fpT3">New Password</span></div>
    </div>
    <div class="fp-panel active" id="fpP1">
      <p style="font-size:.84rem;color:var(--text-gray);line-height:1.6;margin-bottom:16px;">Enter the email address linked to your account and we'll send a one-time code.</p>
      <label class="fp-label" for="fpEmail">Email Address</label>
      <input type="email" id="fpEmail" class="fp-input" placeholder="yourname@pup.edu.ph" autocomplete="email">
      <div class="fp-hint" id="fpEmailHint"></div>
      <button class="fp-btn" id="fpSendBtn" disabled style="margin-top:16px;">
        <span class="fp-spinner"></span><span class="fp-lbl">Send OTP</span>
      </button>
    </div>
    <div class="fp-panel" id="fpP2">
      <p style="font-size:.84rem;color:var(--text-gray);margin:0 0 5px;">We sent a 6-digit code to</p>
      <div class="fp-badge"><span id="fpBadgeEmail"></span></div>
      <p style="font-size:.74rem;color:var(--text-gray);margin-top:8px;margin-bottom:14px;">Expires in <strong>10 minutes</strong>. Check your spam folder if needed.</p>
      <div class="fp-otp-row" id="fpOtpRow">
        <input class="fp-otp-box" type="text" inputmode="numeric" maxlength="1" pattern="[0-9]" autocomplete="one-time-code">
        <input class="fp-otp-box" type="text" inputmode="numeric" maxlength="1" pattern="[0-9]">
        <input class="fp-otp-box" type="text" inputmode="numeric" maxlength="1" pattern="[0-9]">
        <input class="fp-otp-box" type="text" inputmode="numeric" maxlength="1" pattern="[0-9]">
        <input class="fp-otp-box" type="text" inputmode="numeric" maxlength="1" pattern="[0-9]">
        <input class="fp-otp-box" type="text" inputmode="numeric" maxlength="1" pattern="[0-9]">
      </div>
      <button class="fp-btn" id="fpVerifyBtn" disabled>
        <span class="fp-spinner"></span><span class="fp-lbl">Verify Code</span>
      </button>
      <div class="fp-resend">Didn't receive it? <button class="fp-rbtn" id="fpResendBtn" disabled>Resend OTP</button> <span id="fpResendTimer"></span></div>
    </div>
    <div class="fp-panel" id="fpP3">
      <p style="font-size:.84rem;color:var(--text-gray);line-height:1.6;margin-bottom:16px;">Identity verified! Create a strong new password for your account.</p>
      <div style="margin-bottom:13px;">
        <label class="fp-label">New Password</label>
        <div class="fp-pw-wrap">
          <input type="password" id="fpNewPw" class="fp-input" placeholder="Minimum 8 characters" autocomplete="new-password" style="padding-right:42px;">
          <button type="button" class="fp-pw-eye" id="fpEyeBtn1"><i class="bi bi-eye" id="fpEye1"></i></button>
        </div>
        <div class="fp-bar"><div class="fp-bar-fill" id="fpBarFill"></div></div>
        <div class="fp-bar-lbl" id="fpBarLbl" style="color:#9ca3af;">Enter a password</div>
      </div>
      <div style="margin-bottom:6px;">
        <label class="fp-label">Confirm Password</label>
        <div class="fp-pw-wrap">
          <input type="password" id="fpConfPw" class="fp-input" placeholder="Re-enter password" autocomplete="new-password" style="padding-right:42px;">
          <button type="button" class="fp-pw-eye" id="fpEyeBtn2"><i class="bi bi-eye" id="fpEye2"></i></button>
        </div>
        <div class="fp-match" id="fpMatch" style="color:#9ca3af;"></div>
      </div>
      <button class="fp-btn" id="fpResetBtn" disabled>
        <span class="fp-spinner"></span><span class="fp-lbl">Reset Password</span>
      </button>
    </div>
    <div class="fp-panel" id="fpP0">
      <div class="fp-done">
        <div class="fp-done-icon"><i class="bi bi-check-lg"></i></div>
        <h3>Password Reset!</h3>
        <p>Your password has been updated. You can now sign in with your new credentials.</p>
        <button class="fp-btn" id="fpDoneBtn"><span class="fp-lbl">Back to Sign In</span></button>
      </div>
    </div>
  </div>
</div>

<!-- ═══════════════════════════════════════════════════════
     ABOUT US MODAL — PUP Mabini Campus
═══════════════════════════════════════════════════════ -->
<div class="modal-overlay" id="abOverlay" role="dialog" aria-modal="true" aria-label="About PUP AI-Care">
  <div class="ab-modal">
    <div class="ab-header">
      <div class="ab-header-top">
        <div>
          <div class="ab-brand-icon"><i class="bi bi-hospital"></i></div>
          <h2>About PUP AI-Care</h2>
          <p>PUP A. Mabini Campus — Medical Clinic</p>
        </div>
        <button class="ab-close" id="abClose" aria-label="Close"><i class="bi bi-x"></i></button>
      </div>
      <div class="ab-tabs" id="abTabs">
        <button class="ab-tab active" data-tab="overview">Overview</button>
        <button class="ab-tab" data-tab="directory">Staff Directory</button>
        <button class="ab-tab" data-tab="history">History</button>
      </div>
    </div>
    <div class="ab-body">

      <!-- OVERVIEW -->
      <div class="ab-panel active" id="tab-overview">
        <div class="ab-card" style="margin-bottom:20px;">
          <div class="ab-card-head">
            <div class="ab-card-icon"><i class="bi bi-info-circle"></i></div>
            <h4>Who We Are</h4>
          </div>
          <p><strong style="color:var(--primary-color);">PUP AI-Care</strong> is the digital health management system of the Polytechnic University of the Philippines A. Mabini Campus Clinic. We provide comprehensive medical and dental services to the entire PUP community — students, employees, and faculty — with a commitment to compassionate, accessible, and quality healthcare.</p>
          <p>We provide first aid and triage for common illnesses and injuries, assist students with special health needs, and promote health awareness through counseling and education.</p>
        </div>
        <div class="ab-stats">
          <div class="ab-stat"><div class="ab-stat-num">5,000+</div><div class="ab-stat-lbl">Students served annually</div></div>
          <div class="ab-stat"><div class="ab-stat-num">Mon–Fri</div><div class="ab-stat-lbl">8:00 AM – 5:00 PM</div></div>
          <div class="ab-stat"><div class="ab-stat-num">24 hrs</div><div class="ab-stat-lbl">Email response time</div></div>
        </div>
        <p style="font-size:.85rem;font-weight:600;color:var(--text-dark);margin-bottom:10px;">Our Services</p>
        <div class="ab-services-grid">
          <div class="ab-svc"><div class="ab-svc-icon"><i class="bi bi-stethoscope"></i></div><div><div class="ab-svc-name">General Consultation</div><div class="ab-svc-desc">Medical assessment and treatment for common illnesses and injuries.</div></div></div>
          <div class="ab-svc"><div class="ab-svc-icon"><i class="bi bi-heart-pulse"></i></div><div><div class="ab-svc-name">First Aid &amp; Triage</div><div class="ab-svc-desc">Immediate response for accidents and emergency health situations.</div></div></div>
          <div class="ab-svc"><div class="ab-svc-icon"><i class="bi bi-capsule"></i></div><div><div class="ab-svc-name">Medication Dispensing</div><div class="ab-svc-desc">Basic medicines provided to eligible students and staff.</div></div></div>
          <div class="ab-svc"><div class="ab-svc-icon"><i class="bi bi-bandaid"></i></div><div><div class="ab-svc-name">Dental Services</div><div class="ab-svc-desc">Dental check-ups, cleanings, and basic procedures.</div></div></div>
          <div class="ab-svc"><div class="ab-svc-icon"><i class="bi bi-chat-heart"></i></div><div><div class="ab-svc-name">Health Counseling</div><div class="ab-svc-desc">Guidance for mental wellness and personal health development.</div></div></div>
          <div class="ab-svc"><div class="ab-svc-icon"><i class="bi bi-file-medical"></i></div><div><div class="ab-svc-name">Medical Certificates</div><div class="ab-svc-desc">Official documentation for academic and employment purposes.</div></div></div>
        </div>
      </div>

      <!-- STAFF DIRECTORY -->
      <div class="ab-panel" id="tab-directory">
        <div class="ab-card" style="margin-bottom:16px;">
          <div class="ab-card-head"><div class="ab-card-icon"><i class="bi bi-person-lines-fill"></i></div><h4>Staff Directory</h4></div>
          <p>Complete directory of PUP AI-Care clinic personnel at the A. Mabini Campus by department and rank.</p>
        </div>
        <div class="ab-dir-group">
          <div class="ab-dir-group-head" style="background:linear-gradient(135deg,var(--primary-gradient-start),var(--primary-gradient-end));">Medical Physicians</div>
          <div class="ab-dir-row ab-dir-row--chief">
            <div class="ab-dir-avatar" style="background:linear-gradient(135deg,#7f1d1d,#ef4444);">MR</div>
            <div class="ab-dir-info"><div class="ab-dir-name">Mary Grace R. Roxas, MD</div><div class="ab-dir-pos">Chief, Medical Services</div></div>
            <span class="ab-dir-badge" style="background:#fef2f2;color:#991b1b;">Chief</span>
          </div>
          <div class="ab-dir-row">
            <div class="ab-dir-avatar" style="background:linear-gradient(135deg,#b91c1c,#f87171);">MM</div>
            <div class="ab-dir-info"><div class="ab-dir-name">Michelle O. Mallari, MD</div><div class="ab-dir-pos">Medical Officer IV</div></div>
            <span class="ab-dir-badge" style="background:#fef2f2;color:#991b1b;">MO IV</span>
          </div>
          <div class="ab-dir-row">
            <div class="ab-dir-avatar" style="background:linear-gradient(135deg,#b91c1c,#f87171);">FB</div>
            <div class="ab-dir-info"><div class="ab-dir-name">Felicitas A. Bermudez, MD</div><div class="ab-dir-pos">Medical Officer III</div></div>
            <span class="ab-dir-badge" style="background:#fef2f2;color:#991b1b;">MO III</span>
          </div>
          <div class="ab-dir-row">
            <div class="ab-dir-avatar" style="background:linear-gradient(135deg,#b91c1c,#f87171);">MP</div>
            <div class="ab-dir-info"><div class="ab-dir-name">Maria Pia V. Mendez, MD</div><div class="ab-dir-pos">Medical Officer III</div></div>
            <span class="ab-dir-badge" style="background:#fef2f2;color:#991b1b;">MO III</span>
          </div>
        </div>
        <div class="ab-dir-group">
          <div class="ab-dir-group-head" style="background:linear-gradient(135deg,#1d4ed8,#60a5fa);">Nursing Staff</div>
          <div class="ab-dir-row">
            <div class="ab-dir-avatar" style="background:linear-gradient(135deg,#1d4ed8,#60a5fa);">CE</div>
            <div class="ab-dir-info"><div class="ab-dir-name">Christopher Ian P. Egar, RN</div><div class="ab-dir-pos">Nurse II</div></div>
            <span class="ab-dir-badge" style="background:#eff6ff;color:#1d4ed8;">Nurse II</span>
          </div>
          <div class="ab-dir-row">
            <div class="ab-dir-avatar" style="background:linear-gradient(135deg,#1d4ed8,#60a5fa);">JR</div>
            <div class="ab-dir-info"><div class="ab-dir-name">Jean Myreen N. Rivera, RN</div><div class="ab-dir-pos">Nurse I</div></div>
            <span class="ab-dir-badge" style="background:#eff6ff;color:#1d4ed8;">Nurse I</span>
          </div>
          <div class="ab-dir-row">
            <div class="ab-dir-avatar" style="background:linear-gradient(135deg,#1d4ed8,#60a5fa);">AC</div>
            <div class="ab-dir-info"><div class="ab-dir-name">Analyn B. Conde, RN</div><div class="ab-dir-pos">Nurse I</div></div>
            <span class="ab-dir-badge" style="background:#eff6ff;color:#1d4ed8;">Nurse I</span>
          </div>
        </div>
        <div class="ab-dir-group">
          <div class="ab-dir-group-head" style="background:linear-gradient(135deg,#15803d,#4ade80);">Administrative Staff</div>
          <div class="ab-dir-row">
            <div class="ab-dir-avatar" style="background:linear-gradient(135deg,#15803d,#4ade80);">MF</div>
            <div class="ab-dir-info"><div class="ab-dir-name">Myrna D. Fernando</div><div class="ab-dir-pos">Administrative Aide V</div></div>
            <span class="ab-dir-badge" style="background:#f0fdf4;color:#15803d;">Admin Aide V</span>
          </div>
        </div>
      </div>

      <!-- HISTORY -->
      <div class="ab-panel" id="tab-history">
        <div class="ab-card" style="margin-bottom:20px;">
          <div class="ab-card-head"><div class="ab-card-icon"><i class="bi bi-clock-history"></i></div><h4>Our Story</h4></div>
          <p>The PUP A. Mabini Campus Clinic has a rich history of serving the academic community's health needs across the decades — from its founding as a basic health station to a fully digital AI-powered clinic management platform.</p>
        </div>
        <div class="ab-timeline">
          <div class="ab-tl-item"><div class="ab-tl-dot"></div><div class="ab-tl-year">Early Founding</div><div class="ab-tl-event">Establishment of PUP Medical Services</div><div class="ab-tl-desc">The university clinic was founded to provide basic health services to PUP students and staff at the main Manila campus.</div></div>
          <div class="ab-tl-item"><div class="ab-tl-dot"></div><div class="ab-tl-year">Expansion Phase</div><div class="ab-tl-event">Dental Services Added</div><div class="ab-tl-desc">Dental services were integrated into the clinic's offerings, expanding comprehensive care for the PUP community.</div></div>
          <div class="ab-tl-item"><div class="ab-tl-dot"></div><div class="ab-tl-year">Modernization</div><div class="ab-tl-event">Health Programs &amp; Counseling Introduced</div><div class="ab-tl-desc">Mental health awareness programs and individual counseling services were launched to support student well-being holistically.</div></div>
          <div class="ab-tl-item"><div class="ab-tl-dot"></div><div class="ab-tl-year">Digital Era</div><div class="ab-tl-event">PUP AI-Care System Launched</div><div class="ab-tl-desc">The AI-Care digital health management platform was developed to modernize clinic operations — enabling online appointment booking, medical records management, and AI-assisted health tools for the entire PUP Mabini Campus community.</div></div>
        </div>
      </div>

    </div>
  </div>
</div>

<!-- HEADER -->
<header class="main-header">
    <div class="container header-container">
        <a href="#home" class="logo-wrapper">
            <img src="assets/img/pup_logo.png" alt="PUP Logo" class="logo-img">
            <img src="assets/img/BASED IN.png" alt="iTechCare Logo" class="logo-img itechcare-logo">
        </a>
        <nav class="desktop-nav">
            <a href="#home"       class="nav-btn active">Home</a>
            <a href="#about-us"   class="nav-btn">About Us</a>
            <a href="#forms"      class="nav-btn">Forms</a>
            <a href="#faqs"       class="nav-btn">FAQs</a>
            <a href="#contact-us" class="nav-btn">Contact Us</a>
            <!-- <?php include 'includes/translator.php'; ?>  TRANSLATOR -->
        </nav>
        <button class="mobile-toggle" data-bs-toggle="offcanvas" data-bs-target="#mobileMenu" aria-label="Open navigation menu">
            <div class="burger-icon">
                <span></span>
                <span></span>
                <span></span>
            </div>
        </button>
    </div>
</header>

<div class="offcanvas offcanvas-end" tabindex="-1" id="mobileMenu">
    <div class="mobile-menu-header">
        <div class="mobile-menu-brand">
            <div class="mobile-menu-brand-text">
                <h6>AI-Care Portal</h6>
                <small>PUP Medical Clinic</small>
            </div>
        </div>
        <button class="mobile-menu-close" data-bs-dismiss="offcanvas" aria-label="Close menu">
            <i class="bi bi-x-lg"></i>
        </button>
    </div>
    <div class="mobile-nav-body">
        <a href="#home"       class="mobile-nav-link mobile-menu-nav active" data-section="home">Home</a>
        <a href="#about-us"   class="mobile-nav-link mobile-menu-nav" data-section="about-us">About Us</a>
        <a href="#forms"      class="mobile-nav-link mobile-menu-nav" data-section="forms">Forms</a>
        <div class="mobile-nav-divider"></div>
        <a href="#faqs"       class="mobile-nav-link mobile-menu-nav" data-section="faqs">FAQs</a>
        <a href="#contact-us" class="mobile-nav-link mobile-menu-nav" data-section="contact-us">Contact Us</a>
        <div class="mobile-nav-divider"></div>
    </div>
</div>

<!-- HERO -->
<main id="home" class="hero-section">
    <div class="container">
        <div class="row g-5 align-items-stretch">
            <div class="col-lg-7">
                <div class="hero-slider">
                    <div class="hero-slides" id="heroSlides">
                        <img src="assets/img/carousel 1.png" alt="Services 1">
                        <img src="assets/img/carousel 2.png" alt="Services 2">
                        <img src="assets/img/carousel 3.png" alt="Services 3">
                        <img src="assets/img/carousel 4.png" alt="Services 4">
                        <img src="assets/img/carousel 5.png" alt="Services 5">
                        <img src="assets/img/carousel 6.png" alt="Services 6">
                        <img src="assets/img/carousel 7.png" alt="Services 7">
                    </div>
                    <div class="hero-controls">
                        <span id="prevSlide" role="button" aria-label="Previous slide">&laquo;</span>
                        <span id="nextSlide" role="button" aria-label="Next slide">&raquo;</span>
                    </div>
                    <div class="hero-dots" id="heroDots"></div>
                </div>
            </div>
            <div class="col-lg-5 d-flex align-items-center">
                <div class="login-card w-100">
                    <div class="text-center mb-4">
                        <img src="assets/img/logo ai.png" width="100" class="mb-2" alt="AI-Care Logo">
                        <p class="text-muted mb-1">Secure Access Portal</p>
                        <h2>Sign In</h2>
                        <p class="text-muted small">Access your medical portal</p>
                    </div>
                    <form method="POST">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
                        <div class="mb-3">
                            <label class="form-label">Email or ID Number</label>
                            <input type="text" name="identifier" class="form-control" required autocomplete="username">
                        </div>
                        <div class="mb-3">
                            <label class="form-label">Password</label>
                            <div class="pw-field-wrap">
                                <input type="password" name="password" id="loginPassword" class="form-control" required autocomplete="current-password">
                                <button type="button" class="pw-toggle-eye" id="loginEyeBtn" aria-label="Toggle password visibility">
                                    <i class="bi bi-eye" id="loginEyeIcon"></i>
                                </button>
                            </div>
                        </div>
                        <button type="submit" name="signin" class="btn btn-login w-100 mt-2">Sign In</button>
                    </form>
                    <?php if ($login_error !== ''): ?>
                    <div class="alert alert-danger mt-3"><?= htmlspecialchars($login_error) ?></div>
                    <?php endif; ?>

                    <div class="text-center mt-3">
                        <small class="text-muted">
                            Trouble signing in?
                            <a href="#" class="text-danger fw-semibold" id="fpTrigger">Forgot password</a>
                        </small>
                    </div>

                    <!-- ── ADDED: Register button in login card ── -->
                    <div class="mt-3 pt-3" style="border-top: 1px solid #e5e7eb;">
                        <p class="text-center text-muted mb-2" style="font-size:0.82rem;">
                            Don&rsquo;t have an account yet?
                        </p>
                        <a href="auth/register.php" class="btn-register">
                            <i class="bi bi-person-plus-fill me-1"></i> Register
                        </a>
                    </div>

                </div>
            </div>
        </div>
    </div>
</main>

<!-- ABOUT -->
<section id="about-us" class="about-section">
    <div class="container">
        <div class="about-header">
            <h2>At PUP AI-Care</h2>
            <h3>The Clinic provides essential health services to support student well-being within the PUP A. Mabini Campus</h3>
            <p>We provide first aid and triage for common illnesses and injuries, assist students with special health needs, and promote health awareness through counseling and education.</p>
            <button class="btn-yellow" id="abTrigger">More About Us</button>
        </div>
    </div>
</section>

<!-- VALUES -->
<section class="values-section">
    <div class="container">
        <div class="row g-4">
            <div class="col-md-4">
                <div class="value-card">
                    <h4><i class="bi bi-bullseye value-icon"></i> Our Mission</h4>
                    <p>Our mission is to deliver professional medical and dental services.</p>
                    <p>The enhancement of health and local well-being based on health through preventive measures.</p>
                    <p>Providing quality health care, counseling for self-discovery and personal development.</p>
                    <p>The maintenance of quality health care services.</p>
                </div>
            </div>
            <div class="col-md-4">
                <div class="value-card">
                    <h4><i class="bi bi-eye value-icon"></i> Our Vision</h4>
                    <p>The PUP Medical Services is envisioned to create a highly productive PUP Community where individuals achieve and maintain optimum well-being and exercise responsible behavior.</p>
                </div>
            </div>
            <div class="col-md-4">
                <div class="value-card">
                    <h4><i class="bi bi-heart value-icon"></i> Core Values</h4>
                    <p>Compassion, Dedication, Innovation, and Accountability.</p>
                    <p>We are committed to delivering quality services while upholding integrity and respect for every individual's well-being.</p>
                </div>
            </div>
        </div>
    </div>
</section>

<!-- FORMS -->
<section id="forms" class="forms-section">
    <div class="container">
        <div class="section-title">
            <h2>Downloadable Forms</h2>
            <p>Download and fill out these forms before your appointment to save time at the clinic</p>
        </div>
        <div class="row g-4">
            <div class="col-md-6">
                <div class="form-card">
                    <div class="form-badge">PUP-HERE-6-MEDS-004 &bull; Rev.1</div>
                    <h4>Health Examination Record</h4>
                    <p>The official PUP Medical Services health examination form required for all faculty, administrative employees, and students. It covers your past medical and family history, personal lifestyle habits, and a complete physical examination record including vital signs, body systems assessment, working impression, and physician referral fields. Fill this out prior to your clinic consultation.</p>
                    <a href="assets/forms/health_examination_record.pdf" class="btn-download" download="PUP_Health_Examination_Record.pdf">
                        <i class="bi bi-download me-2"></i>Download Medical Slip
                    </a>
                    <div class="form-meta">PDF Format &bull; Official PUP Medical Services Form</div>
                </div>
            </div>
            <div class="col-md-6">
                <div class="form-card">
                    <div class="form-badge">PUP Medical Service Department</div>
                    <h4>Declaration of Medical Information &amp; Consent Form</h4>
                    <p>This form is required for students seeking medical clearance for off-campus activities. By signing, you certify that all health information provided to the PUP physician and nurses is true and complete, disclose any medical conditions affecting activity participation, and voluntarily consent to the collection and processing of your personal health data in compliance with the Data Privacy Act of 2012. Guardian co-signature is required for students under 18.</p>
                    <a href="assets/forms/consent_declaration_form.pdf" class="btn-download" download="PUP_Consent_Declaration_Form.pdf">
                        <i class="bi bi-download me-2"></i>Download Consent Form
                    </a>
                    <div class="form-meta">PDF Format &bull; Data Privacy Act of 2012 Compliant</div>
                </div>
            </div>
        </div>
    </div>
</section>

<!-- FAQ -->
<section id="faqs" class="faq-section">
    <div class="container">
        <div class="section-title">
            <h2>Frequently Asked Questions</h2>
            <p>Find quick answers about the PUP A. Mabini Campus clinic</p>
        </div>
        <div class="faq-search-row">
            <input type="text" id="faq-search" placeholder="Search questions…" oninput="faqFilter()">
        </div>
        <div class="faq-cats">
            <button class="cat-btn active" onclick="faqSetCat('all',this)">All</button>
            <button class="cat-btn" onclick="faqSetCat('appointments',this)">Appointments</button>
            <button class="cat-btn" onclick="faqSetCat('services',this)">Services</button>
            <button class="cat-btn" onclick="faqSetCat('access',this)">Access &amp; Account</button>
            <button class="cat-btn" onclick="faqSetCat('general',this)">General</button>
        </div>
        <div class="faq-list" id="faq-list"></div>
        <div class="faq-no-results" id="faq-no-results">No questions match your search.</div>
    </div>
</section>

<!-- CONTACT -->
<section id="contact-us" class="contact-section">
    <div class="container" style="position:relative;z-index:1;">
        <div class="contact-header">
            <h2>Get in Touch</h2>
            <p>We're here to help the PUP Mabini Campus community — reach out through any of these channels</p>
        </div>

        <div class="contact-grid-2">
            <!-- LEFT: Info + Social -->
            <div class="contact-info-col">
                <div class="contact-card">
                    <h4><i class="bi bi-hospital-fill" style="color:#fca5a5;"></i> Clinic Information</h4>
                    <div class="contact-item">
                        <div class="contact-item-icon"><i class="bi bi-geo-alt-fill"></i></div>
                        <div class="contact-item-body">
                            <div class="contact-item-label">Address</div>
                            <div class="contact-item-value">
                                <a href="https://maps.google.com/?q=Polytechnic+University+of+the+Philippines+Sta+Mesa+Manila" target="_blank" rel="noopener">
                                    PUP A. Mabini Campus, Sta. Mesa, Manila
                                </a>
                            </div>
                        </div>
                    </div>
                    <div class="contact-item">
                        <div class="contact-item-icon"><i class="bi bi-telephone-fill"></i></div>
                        <div class="contact-item-body">
                            <div class="contact-item-label">Clinic Line</div>
                            <div class="contact-item-value">
                                <a href="tel:+63253351787">(02) 5335-1787</a><br>
                                <small style="color:rgba(255,255,255,0.4);">Mon–Fri, 8:00 AM – 5:00 PM</small>
                            </div>
                        </div>
                    </div>
                    <div class="contact-item">
                        <div class="contact-item-icon" style="background:rgba(239,68,68,0.2);color:#f87171;"><i class="bi bi-telephone-fill"></i></div>
                        <div class="contact-item-body">
                            <div class="contact-item-label">Emergency Hotline <span class="emergency-badge">24/7</span></div>
                            <div class="contact-item-value">
                                <a href="tel:+63253351911" style="color:#f87171;font-weight:700;">(02) 5335-1911</a>
                            </div>
                        </div>
                    </div>
                    <div class="contact-item">
                        <div class="contact-item-icon"><i class="bi bi-envelope-fill"></i></div>
                        <div class="contact-item-body">
                            <div class="contact-item-label">Email</div>
                            <div class="contact-item-value">
                                <a href="mailto:clinic@pup.edu.ph">clinic@pup.edu.ph</a><br>
                                <a href="mailto:aicare@pup.edu.ph">aicare@pup.edu.ph</a>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="contact-card">
                    <h4><i class="bi bi-patch-check-fill" style="color:#fca5a5;"></i> Follow PUP Official</h4>
                    <a class="fb-link-item" href="https://www.facebook.com/ThePUPOfficial" target="_blank" rel="noopener">
                        <div class="fb-link-icon"><i class="bi bi-facebook"></i></div>
                        <div>
                            <div class="fb-link-name">Facebook — PUP Official</div>
                            <div class="fb-link-handle">@ThePUPOfficial</div>
                        </div>
                        <i class="bi bi-box-arrow-up-right ms-auto" style="color:rgba(255,255,255,0.3);font-size:0.8rem;"></i>
                    </a>
                    <p style="font-size:0.72rem;color:rgba(255,255,255,0.35);margin:12px 0 0;line-height:1.5;">
                        Only verified official PUP accounts are listed. Always verify the blue checkmark before engaging.
                    </p>
                </div>
            </div>

            <!-- RIGHT: Contact Form -->
            <div class="contact-form-card">
                <h4>Send Us a Message</h4>
                <p>We typically respond within 24 hours on business days.</p>
                <div id="cfForm">

                    <div class="cf-row">
                        <div>
                            <label class="cf-label" for="cfName">Full Name <span style="color:#f87171;">*</span></label>
                            <input type="text" id="cfName" class="cf-input" placeholder="Juan Dela Cruz"
                                   oninput="cfValidateName(this)" autocomplete="name">
                            <div class="cf-field-hint" id="cfNameHint"></div>
                        </div>
                        <div>
                            <label class="cf-label" for="cfId">Student / Employee ID <span style="color:#f87171;">*</span></label>
                            <input type="text" id="cfId" class="cf-input" placeholder="2023-12345"
                                   oninput="cfValidateId(this)" autocomplete="off" maxlength="12">
                            <div class="cf-field-hint" id="cfIdHint"></div>
                        </div>
                    </div>

                    <label class="cf-label" for="cfEmail">Email Address <span style="color:#f87171;">*</span></label>
                    <input type="email" id="cfEmail" class="cf-input" placeholder="yourname@gmail.com or @pup.edu.ph"
                           oninput="cfValidateEmail(this)" autocomplete="email">
                    <div class="cf-field-hint" id="cfEmailHint"></div>

                    <label class="cf-label" for="cfSubject">Subject <span style="color:#f87171;">*</span></label>
                    <select id="cfSubject" class="cf-input" onchange="cfValidateSubject(this)" style="cursor:pointer;">
                        <option value="" disabled selected style="color:rgba(255,255,255,0.4);">Select a topic…</option>
                        <option value="Appointment Inquiry">Appointment Inquiry</option>
                        <option value="Medical Records Request">Medical Records Request</option>
                        <option value="Form / Document Concern">Form / Document Concern</option>
                        <option value="Feedback or Suggestion">Feedback or Suggestion</option>
                        <option value="Other">Other</option>
                    </select>
                    <div class="cf-field-hint" id="cfSubjectHint"></div>

                    <label class="cf-label" for="cfMsg">Message <span style="color:#f87171;">*</span></label>
                    <textarea id="cfMsg" class="cf-input" placeholder="Describe your concern…"
                              oninput="cfValidateMsg(this)" maxlength="2000"></textarea>
                    <div class="cf-char-count"><span id="cfMsgCount">0</span>/2000</div>
                    <div class="cf-field-hint" id="cfMsgHint"></div>

                    <button class="cf-submit" id="cfSubmitBtn" onclick="cfSubmit()" disabled>
                        <i class="bi bi-send"></i> Send Message
                    </button>
                    <p id="cfError" style="display:none;font-size:0.78rem;color:#fca5a5;margin-top:10px;"></p>
                </div>

                <div class="cf-success" id="cfSuccess">
                    <i class="bi bi-check-circle-fill" style="color:#86efac;"></i>
                    <strong style="color:#f1f5f9;display:block;margin-bottom:4px;">Message Sent!</strong>
                    <span style="color:rgba(255,255,255,0.55);">Thank you. Our team will get back to you within 24 hours.</span>
                </div>
            </div>
        </div>
    </div>

    <div class="contact-footer-bar">
        Academic Prototype &mdash; PUP A. Mabini Campus Clinic Management System
    </div>
</section>

<script src="https://cdnjs.cloudflare.com/ajax/libs/bootstrap/5.3.2/js/bootstrap.bundle.min.js"></script>
<script>
document.addEventListener('DOMContentLoaded', () => {

    // ════════════════════════════════════════════════════════════════════
    // CAROUSEL
    // ════════════════════════════════════════════════════════════════════
    const slides    = document.querySelectorAll('#heroSlides img');
    const dotsWrap  = document.getElementById('heroDots');
    const track     = document.getElementById('heroSlides');
    let cur         = 0;
    let autoTimer   = null;
    let isAnimating = false;

    slides.forEach((_, i) => {
        const d = document.createElement('span');
        if (i === 0) d.classList.add('active');
        d.addEventListener('click', () => goTo(i));
        dotsWrap.appendChild(d);
    });

    function goTo(i) {
        if (isAnimating) return;
        isAnimating = true;
        cur = (i + slides.length) % slides.length;
        track.style.transform = `translateX(-${cur * 100}%)`;
        document.querySelectorAll('#heroDots span').forEach((d, j) => d.classList.toggle('active', j === cur));
        setTimeout(() => { isAnimating = false; }, 520);
    }

    function startAuto() {
        stopAuto();
        autoTimer = setInterval(() => goTo(cur + 1), 5000);
    }

    function stopAuto() {
        if (autoTimer) { clearInterval(autoTimer); autoTimer = null; }
    }

    document.getElementById('prevSlide').addEventListener('click', () => {
        stopAuto(); goTo(cur - 1); startAuto();
    });
    document.getElementById('nextSlide').addEventListener('click', () => {
        stopAuto(); goTo(cur + 1); startAuto();
    });

    startAuto();

    // ════════════════════════════════════════════════════════════════════
    // LOGIN PASSWORD EYE TOGGLE
    // ════════════════════════════════════════════════════════════════════
    const loginPw   = document.getElementById('loginPassword');
    const loginEye  = document.getElementById('loginEyeIcon');
    document.getElementById('loginEyeBtn').addEventListener('click', () => {
        const hide = loginPw.type === 'password';
        loginPw.type   = hide ? 'text' : 'password';
        loginEye.className = hide ? 'bi bi-eye-slash' : 'bi bi-eye';
    });

    // ════════════════════════════════════════════════════════════════════
    // NAV — smooth scroll (desktop)
    // ════════════════════════════════════════════════════════════════════
    const headerHeight = document.querySelector('.main-header').offsetHeight;
    document.querySelectorAll('.nav-btn').forEach(link => {
        link.addEventListener('click', function(e) {
            const href = this.getAttribute('href');
            if (href && href.startsWith('#')) {
                e.preventDefault();
                const target = document.querySelector(href);
                if (target) {
                    const top = target.getBoundingClientRect().top + window.scrollY - headerHeight;
                    window.scrollTo({ top, behavior: 'smooth' });
                }
            }
            document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
            this.classList.add('active');
        });
    });

    // ════════════════════════════════════════════════════════════════════
    // MOBILE MENU — close then scroll to section
    // ════════════════════════════════════════════════════════════════════
    const mobileMenuEl = document.getElementById('mobileMenu');
    const bsOffcanvas  = bootstrap.Offcanvas.getOrCreateInstance(mobileMenuEl);

    document.querySelectorAll('.mobile-menu-nav').forEach(link => {
        link.addEventListener('click', function(e) {
            e.preventDefault();
            const href = this.getAttribute('href');

            document.querySelectorAll('.mobile-menu-nav').forEach(b => b.classList.remove('active'));
            this.classList.add('active');

            bsOffcanvas.hide();
            mobileMenuEl.addEventListener('hidden.bs.offcanvas', function scrollAfterClose() {
                mobileMenuEl.removeEventListener('hidden.bs.offcanvas', scrollAfterClose);
                const target = document.querySelector(href);
                if (target) {
                    const top = target.getBoundingClientRect().top + window.scrollY - headerHeight;
                    window.scrollTo({ top, behavior: 'smooth' });
                }
            }, { once: true });
        });
    });

    const hdr = document.querySelector('.main-header');
    window.addEventListener('scroll', () => {
        hdr.style.boxShadow  = window.scrollY > 10 ? "0 8px 30px -5px rgba(0,0,0,.15)" : "0 4px 20px -5px rgba(0,0,0,.1)";
        hdr.style.background = window.scrollY > 10 ? "rgba(255,255,255,.98)" : "rgba(255,255,255,.95)";
    });

    // ════════════════════════════════════════════════════════════════════
    // ABOUT US MODAL
    // ════════════════════════════════════════════════════════════════════
    const abOverlay = document.getElementById('abOverlay');
    document.getElementById('abTrigger').addEventListener('click', () => { abOverlay.classList.add('show'); document.body.style.overflow = 'hidden'; });
    document.getElementById('abClose').addEventListener('click',   () => { abOverlay.classList.remove('show'); document.body.style.overflow = ''; });
    abOverlay.addEventListener('click', e => { if (e.target === abOverlay) { abOverlay.classList.remove('show'); document.body.style.overflow = ''; } });
    document.querySelectorAll('.ab-tab').forEach(tab => {
        tab.addEventListener('click', () => {
            document.querySelectorAll('.ab-tab').forEach(t => t.classList.remove('active'));
            document.querySelectorAll('.ab-panel').forEach(p => p.classList.remove('active'));
            tab.classList.add('active');
            document.getElementById('tab-' + tab.dataset.tab).classList.add('active');
        });
    });

    // ════════════════════════════════════════════════════════════════════
    // FORGOT PASSWORD MODAL
    // ════════════════════════════════════════════════════════════════════
    const fpOverlay = document.getElementById('fpOverlay');
    const fpClose   = document.getElementById('fpClose');
    let step = 1;
    let resendTick = null;
    let emailUsed  = '';

    function openFP()  { fpOverlay.classList.add('show'); document.body.style.overflow = 'hidden'; }
    function closeFP() { fpOverlay.classList.remove('show'); document.body.style.overflow = ''; }

    document.getElementById('fpTrigger').addEventListener('click', e => { e.preventDefault(); fullReset(); openFP(); });
    fpClose.addEventListener('click', () => { if (step === 1 || step === 0) closeFP(); });
    fpOverlay.addEventListener('click', e => { if (e.target === fpOverlay && (step===1||step===0)) closeFP(); });
    document.addEventListener('keydown', e => {
        if (e.key === 'Escape') {
            if (fpOverlay.classList.contains('show') && (step===1||step===0)) closeFP();
            if (abOverlay.classList.contains('show')) { abOverlay.classList.remove('show'); document.body.style.overflow = ''; }
        }
    });

    function goToStep(s) {
        step = s;
        ['fpP0','fpP1','fpP2','fpP3'].forEach(id => document.getElementById(id).classList.remove('active'));
        document.getElementById(s === 0 ? 'fpP0' : `fpP${s}`).classList.add('active');
        const stepper = document.getElementById('fpStepper');
        stepper.style.display = (s === 0) ? 'none' : '';
        if (s >= 1 && s <= 3) {
            for (let i = 1; i <= 3; i++) {
                const c = document.getElementById(`fpS${i}`);
                const t = document.getElementById(`fpT${i}`);
                c.innerHTML = i < s ? '<i class="bi bi-check-lg"></i>' : String(i);
                c.className = 'fp-snum' + (i===s ? ' active' : i<s ? ' done' : '');
                t.className = 'fp-stxt' + (i===s ? ' active' : '');
            }
            document.getElementById('fpL1').className = 'fp-line' + (s>=2 ? ' done' : '');
            document.getElementById('fpL2').className = 'fp-line' + (s>=3 ? ' done' : '');
        }
        fpClose.style.display = (s===2||s===3) ? 'none' : '';
        clearAlert();
    }

    function showAlert(msg, type) {
        const box = document.getElementById('fpAlert');
        const icon = document.getElementById('fpAlertIcon');
        const txt  = document.getElementById('fpAlertTxt');
        box.className  = `fp-alert ${type}`;
        icon.className = `bi bi-${type==='ok' ? 'check-circle' : 'exclamation-circle'} flex-shrink-0`;
        txt.textContent = msg;
    }
    function clearAlert() { document.getElementById('fpAlert').className = 'fp-alert hidden'; }
    function setLoad(btn, on) { btn.disabled = on; btn.classList.toggle('loading', on); }

    async function fpPost(data) {
        const fd = new FormData();
        Object.entries(data).forEach(([k,v]) => fd.append(k,v));
        const r = await fetch(location.href, { method: 'POST', body: fd });
        return r.json();
    }

    function fullReset() {
        emailUsed = '';
        const emailEl = document.getElementById('fpEmail');
        emailEl.value = ''; emailEl.className = 'fp-input';
        document.getElementById('fpEmailHint').textContent = '';
        document.getElementById('fpSendBtn').disabled = true;
        clearOtp();
        document.getElementById('fpNewPw').value = '';
        document.getElementById('fpConfPw').value = '';
        document.getElementById('fpBarFill').style.width = '0';
        document.getElementById('fpBarLbl').textContent = 'Enter a password';
        document.getElementById('fpBarLbl').style.color = '#9ca3af';
        document.getElementById('fpMatch').textContent = '';
        document.getElementById('fpResetBtn').disabled = true;
        if (resendTick) clearInterval(resendTick);
        goToStep(1);
    }

    // Step 1 — Email
    const emailEl  = document.getElementById('fpEmail');
    const emailHnt = document.getElementById('fpEmailHint');
    const sendBtn  = document.getElementById('fpSendBtn');
    emailEl.addEventListener('input', () => {
        const v = emailEl.value.trim();
        if (!v) { emailEl.className='fp-input'; emailHnt.className='fp-hint'; emailHnt.textContent=''; sendBtn.disabled=true; return; }
        const valid = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v);
        emailEl.className  = 'fp-input ' + (valid ? 'valid' : 'invalid');
        emailHnt.className = 'fp-hint '  + (valid ? 'ok'   : 'err');
        emailHnt.textContent = valid ? '✓ Looks good!' : '✗ Please enter a valid email address';
        sendBtn.disabled = !valid;
    });
    emailEl.addEventListener('keydown', e => { if (e.key==='Enter' && !sendBtn.disabled) sendBtn.click(); });
    sendBtn.addEventListener('click', async () => {
        const email = emailEl.value.trim();
        setLoad(sendBtn, true); clearAlert();
        try {
            const res = await fpPost({ fp_action: 'send_otp', email });
            if (res.ok) { emailUsed = email; document.getElementById('fpBadgeEmail').textContent = email; goToStep(2); showAlert(res.msg,'ok'); clearOtp(); startCountdown(60); setTimeout(() => document.querySelectorAll('.fp-otp-box')[0]?.focus(), 80); }
            else { showAlert(res.msg,'err'); }
        } catch { showAlert('Network error. Please try again.','err'); }
        finally { setLoad(sendBtn, false); }
    });

    // Step 2 — OTP
    const otpBoxes  = document.querySelectorAll('.fp-otp-box');
    const verifyBtn = document.getElementById('fpVerifyBtn');
    function getOtp() { return Array.from(otpBoxes).map(b=>b.value.replace(/\D/g,'').slice(0,1)).join(''); }
    function clearOtp() { otpBoxes.forEach(b=>{b.value='';b.className='fp-otp-box';}); if(verifyBtn) verifyBtn.disabled=true; }
    function shakeOtp() { otpBoxes.forEach(b=>{b.classList.add('shake');setTimeout(()=>b.classList.remove('shake'),500);}); }
    otpBoxes.forEach((box,i) => {
        box.addEventListener('input', () => {
            box.value = box.value.replace(/\D/g,'').slice(0,1);
            box.classList.toggle('filled', !!box.value);
            if (box.value && i < otpBoxes.length-1) otpBoxes[i+1].focus();
            verifyBtn.disabled = getOtp().length < 6;
        });
        box.addEventListener('keydown', e => {
            if (e.key==='Backspace' && !box.value && i>0) { otpBoxes[i-1].value=''; otpBoxes[i-1].classList.remove('filled'); otpBoxes[i-1].focus(); verifyBtn.disabled=true; }
            if (e.key==='Enter' && !verifyBtn.disabled) verifyBtn.click();
        });
        box.addEventListener('paste', e => {
            e.preventDefault();
            const d = (e.clipboardData||window.clipboardData).getData('text').replace(/\D/g,'').slice(0,6);
            d.split('').forEach((c,j)=>{if(otpBoxes[j]){otpBoxes[j].value=c;otpBoxes[j].classList.add('filled');}});
            otpBoxes[Math.min(d.length,otpBoxes.length-1)].focus();
            verifyBtn.disabled = getOtp().length < 6;
        });
    });
    verifyBtn.addEventListener('click', async () => {
        const otp = getOtp(); if(otp.length<6) return;
        setLoad(verifyBtn,true); clearAlert();
        try {
            const res = await fpPost({fp_action:'verify_otp',otp});
            if(res.ok){if(resendTick)clearInterval(resendTick);goToStep(3);showAlert(res.msg,'ok');setTimeout(()=>document.getElementById('fpNewPw')?.focus(),80);}
            else{shakeOtp();showAlert(res.msg,'err');if(res.expired||res.reset)setTimeout(()=>{goToStep(1);clearAlert();},2200);}
        } catch{showAlert('Network error. Please try again.','err');}
        finally{setLoad(verifyBtn,false);}
    });
    const resendBtn   = document.getElementById('fpResendBtn');
    const resendTimer = document.getElementById('fpResendTimer');
    function startCountdown(secs) {
        resendBtn.disabled=true;
        if(resendTick)clearInterval(resendTick);
        let s=secs; resendTimer.textContent=`in ${s}s`;
        resendTick=setInterval(()=>{s--;if(s<=0){clearInterval(resendTick);resendTimer.textContent='';resendBtn.disabled=false;}else{resendTimer.textContent=`in ${s}s`;}},1000);
    }
    resendBtn.addEventListener('click',async()=>{
        if(!emailUsed)return; resendBtn.disabled=true; clearAlert();
        try{
            const res=await fpPost({fp_action:'send_otp',email:emailUsed});
            if(res.ok){showAlert('A new OTP has been sent to your email.','ok');clearOtp();startCountdown(60);setTimeout(()=>otpBoxes[0]?.focus(),80);}
            else{showAlert(res.msg,'err');startCountdown(15);}
        }
        catch{showAlert('Network error. Please try again.','err');startCountdown(15);}
    });

    // Step 3 — New Password
    const newPw   = document.getElementById('fpNewPw');
    const confPw  = document.getElementById('fpConfPw');
    const barFill = document.getElementById('fpBarFill');
    const barLbl  = document.getElementById('fpBarLbl');
    const matchLb = document.getElementById('fpMatch');
    const resetBt = document.getElementById('fpResetBtn');
    const strCfg  = [{c:'#ef4444',t:'Too weak'},{c:'#f97316',t:'Weak'},{c:'#eab308',t:'Fair'},{c:'#22c55e',t:'Good'},{c:'#16a34a',t:'Strong'},{c:'#15803d',t:'Very strong'}];
    function pwStr(pw){let s=0;if(pw.length>=8)s++;if(pw.length>=12)s++;if(/[A-Z]/.test(pw))s++;if(/[0-9]/.test(pw))s++;if(/[^A-Za-z0-9]/.test(pw))s++;return s;}
    function checkReset(){resetBt.disabled=newPw.value.length<8||newPw.value!==confPw.value;}
    newPw.addEventListener('input',()=>{const pw=newPw.value,s=pwStr(pw),c=strCfg[Math.max(0,s-(pw.length?0:1))]||strCfg[0];barFill.style.width=pw.length?Math.min(100,s*20)+'%':'0';barFill.style.background=c.c;barLbl.textContent=pw.length?c.t:'Enter a password';barLbl.style.color=pw.length?c.c:'#9ca3af';updateMatch();checkReset();});
    confPw.addEventListener('input',()=>{updateMatch();checkReset();});
    function updateMatch(){const a=newPw.value,b=confPw.value;if(!b){matchLb.textContent='';return;}if(a===b){matchLb.textContent='✓ Passwords match';matchLb.style.color='#16a34a';}else{matchLb.textContent='✗ Passwords do not match';matchLb.style.color='#ef4444';}}
    document.getElementById('fpEyeBtn1').addEventListener('click',()=>{const h=newPw.type==='password';newPw.type=h?'text':'password';document.getElementById('fpEye1').className=h?'bi bi-eye-slash':'bi bi-eye';});
    document.getElementById('fpEyeBtn2').addEventListener('click',()=>{const h=confPw.type==='password';confPw.type=h?'text':'password';document.getElementById('fpEye2').className=h?'bi bi-eye-slash':'bi bi-eye';});
    resetBt.addEventListener('click',async()=>{
        if(newPw.value.length<8||newPw.value!==confPw.value)return;
        setLoad(resetBt,true);clearAlert();
        try{
            const res=await fpPost({fp_action:'reset_password',new_password:newPw.value,confirm_password:confPw.value});
            if(res.ok){goToStep(0);}
            else{showAlert(res.msg,'err');if(res.reset)setTimeout(()=>{fullReset();clearAlert();},2200);}
        }
        catch{showAlert('Network error. Please try again.','err');}
        finally{setLoad(resetBt,false);}
    });
    document.getElementById('fpDoneBtn').addEventListener('click',()=>{closeFP();fullReset();});

}); // end DOMContentLoaded

// ════════════════════════════════════════════════════════════════════
// FAQ
// ════════════════════════════════════════════════════════════════════
const FAQ_DATA = [
    { cat:'appointments', q:'How do I book an appointment?', a:'Log in to the portal and go to "Book Appointment." Select your preferred date, time, and appointment type. Provide your contact number and reason for visit, then confirm your booking.' },
    { cat:'appointments', q:'What should I bring to my appointment?', a:'Bring your valid PUP ID, any relevant medical documents or previous records, and a list of current medications if applicable.' },
    { cat:'appointments', q:'How can I cancel or reschedule my appointment?', a:'You can cancel or reschedule via the appointment management section after logging in. Please give at least 24 hours notice to avoid affecting your booking priority.' },
    { cat:'appointments', q:'How far in advance can I book an appointment?', a:'Appointments can be booked up to 30 days in advance. Walk-ins are also accommodated subject to slot availability.' },
    { cat:'services', q:'What services does the clinic offer?', a:'We offer general consultations, first aid and triage, medication dispensing, dental services, health counseling, and issuance of medical certificates.' },
    { cat:'services', q:'Are clinic services free for students?', a:'Yes. Basic consultations and most services are free for enrolled PUP students with a valid PUP ID. Some specialized procedures may have minimal fees.' },
    { cat:'services', q:"What are the clinic's operating hours?", a:'The clinic is open Monday to Friday, 8:00 AM – 5:00 PM. We are closed on weekends and public holidays. For emergencies, call (02) 5335-1911.' },
    { cat:'services', q:'Does the clinic issue medical certificates?', a:'Yes. Medical certificates for academic or employment purposes are available. Bring your PUP ID and complete a consultation first before requesting a certificate.' },
    { cat:'access', q:'Who can use PUP AI-Care?', a:'Enrolled PUP students, faculty, and employees at the A. Mabini Campus may use the clinic. Dependents of faculty or staff may also access services with a referral from HR.' },
    { cat:'access', q:'How do I log in to the portal?', a:'You can log in using your registered email address, student number, employee number, or medical license number, along with your password.' },
    { cat:'access', q:'I forgot my password. What should I do?', a:'Click "Forgot Password" on the sign-in page. Enter your registered email address and follow the OTP verification steps to reset your password securely.' },
    { cat:'general', q:'Where is the clinic located?', a:'The clinic is located at the PUP A. Mabini Campus, Sta. Mesa, Manila. You can reach us by phone at (02) 5335-1787 or by email at clinic@pup.edu.ph.' },
    { cat:'general', q:'Is my medical information kept confidential?', a:'Absolutely. All patient records and consultation details are strictly confidential and handled in accordance with the Data Privacy Act of 2012.' },
    { cat:'general', q:'What do I do in a medical emergency on campus?', a:'Call the emergency hotline at (02) 5335-1911 or proceed directly to the clinic. Staff are trained in first aid and can coordinate with nearby hospitals when needed.' },
];

let faqActiveCat = 'all';

function faqHL(text, kw) {
    if (!kw) return text;
    const re = new RegExp('(' + kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ')', 'gi');
    return text.replace(re, '<mark>$1</mark>');
}

function faqRender() {
    const kw   = document.getElementById('faq-search').value.trim().toLowerCase();
    const list  = document.getElementById('faq-list');
    list.innerHTML = '';
    let visible = 0;
    FAQ_DATA.forEach(f => {
        const catOk = faqActiveCat === 'all' || f.cat === faqActiveCat;
        const kwOk  = !kw || f.q.toLowerCase().includes(kw) || f.a.toLowerCase().includes(kw);
        if (!catOk || !kwOk) return;
        visible++;
        const item = document.createElement('div');
        item.className = 'faq-item';
        item.innerHTML = `
            <button class="faq-q-btn" onclick="faqToggle(this)" aria-expanded="false">
                <span>${faqHL(f.q, kw)}</span>
                <svg class="faq-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="6 9 12 15 18 9"/></svg>
            </button>
            <div class="faq-answer-wrap">
                <div class="faq-answer-inner">${faqHL(f.a, kw)}</div>
            </div>`;
        list.appendChild(item);
    });
    document.getElementById('faq-no-results').style.display = visible ? 'none' : 'block';
}

function faqToggle(btn) {
    const isOpen = btn.classList.contains('open');
    document.querySelectorAll('.faq-q-btn').forEach(b => { b.classList.remove('open'); b.setAttribute('aria-expanded','false'); b.nextElementSibling.classList.remove('open'); });
    if (!isOpen) { btn.classList.add('open'); btn.setAttribute('aria-expanded','true'); btn.nextElementSibling.classList.add('open'); }
}

function faqFilter() { faqRender(); }
function faqSetCat(cat, el) { faqActiveCat = cat; document.querySelectorAll('.cat-btn').forEach(b=>b.classList.remove('active')); el.classList.add('active'); faqRender(); }

faqRender();

// ════════════════════════════════════════════════════════════════════
// CONTACT FORM VALIDATORS
// ════════════════════════════════════════════════════════════════════

const CF_ID_REGEX = /^\d{4}-\d{4,6}$/;
const CF_EMAIL_ALLOWED_DOMAINS = ['gmail.com', 'pup.edu.ph'];

function cfSetState(input, hintId, ok, msg) {
    input.classList.toggle('cf-valid',   ok);
    input.classList.toggle('cf-invalid', !ok && msg !== '');
    const hint = document.getElementById(hintId);
    if (hint) {
        hint.textContent = msg;
        hint.className   = 'cf-field-hint' + (msg ? (ok ? ' ok' : ' err') : '');
    }
    cfUpdateSubmit();
}

function cfValidateName(el) {
    const v = el.value.trim();
    if (!v)             return cfSetState(el, 'cfNameHint', false, 'Full name is required.');
    if (v.length < 2)   return cfSetState(el, 'cfNameHint', false, 'Name is too short.');
    if (v.length > 100) return cfSetState(el, 'cfNameHint', false, 'Name is too long.');
    if (!/^[\u00C0-\u024FA-Za-z\s.\'-]+$/.test(v)) return cfSetState(el, 'cfNameHint', false, 'Only letters, spaces, and basic punctuation allowed.');
    cfSetState(el, 'cfNameHint', true, '✓ Looks good!');
}

function cfValidateId(el) {
    let v = el.value.replace(/[^0-9-]/g, '');
    if (v.length > 4 && !v.includes('-')) {
        v = v.slice(0, 4) + '-' + v.slice(4);
    }
    el.value = v;
    if (!v) return cfSetState(el, 'cfIdHint', false, 'ID number is required.');
    if (!CF_ID_REGEX.test(v)) return cfSetState(el, 'cfIdHint', false, 'Format must be YYYY-NNNNN (e.g., 2023-12345).');
    const year = parseInt(v.slice(0, 4));
    if (year < 1990 || year > new Date().getFullYear() + 1)
        return cfSetState(el, 'cfIdHint', false, 'Year part looks incorrect.');
    cfSetState(el, 'cfIdHint', true, '✓ Valid format!');
}

function cfValidateEmail(el) {
    const v = el.value.trim();
    if (!v) return cfSetState(el, 'cfEmailHint', false, 'Email address is required.');
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
    if (!emailRegex.test(v)) return cfSetState(el, 'cfEmailHint', false, 'Please enter a valid email address.');
    const domain = v.split('@')[1].toLowerCase();
    if (!CF_EMAIL_ALLOWED_DOMAINS.includes(domain))
        return cfSetState(el, 'cfEmailHint', false, 'Use your @gmail.com or @pup.edu.ph address.');
    cfSetState(el, 'cfEmailHint', true, '✓ Valid email!');
}

function cfValidateSubject(el) {
    const v = el.value;
    if (!v) return cfSetState(el, 'cfSubjectHint', false, 'Please select a subject.');
    cfSetState(el, 'cfSubjectHint', true, '');
}

function cfValidateMsg(el) {
    const v = el.value.trim();
    document.getElementById('cfMsgCount').textContent = el.value.length;
    if (!v)            return cfSetState(el, 'cfMsgHint', false, 'Message is required.');
    if (v.length < 10) return cfSetState(el, 'cfMsgHint', false, 'Please write at least 10 characters.');
    if (v.length > 2000) return cfSetState(el, 'cfMsgHint', false, 'Message exceeds 2000 characters.');
    cfSetState(el, 'cfMsgHint', true, '✓');
}

function cfUpdateSubmit() {
    const checks = [
        document.getElementById('cfName')?.classList.contains('cf-valid'),
        document.getElementById('cfId')?.classList.contains('cf-valid'),
        document.getElementById('cfEmail')?.classList.contains('cf-valid'),
        document.getElementById('cfSubject')?.classList.contains('cf-valid'),
        document.getElementById('cfMsg')?.classList.contains('cf-valid'),
    ];
    document.getElementById('cfSubmitBtn').disabled = !checks.every(Boolean);
}

async function cfSubmit() {
    cfValidateName(document.getElementById('cfName'));
    cfValidateId(document.getElementById('cfId'));
    cfValidateEmail(document.getElementById('cfEmail'));
    cfValidateSubject(document.getElementById('cfSubject'));
    cfValidateMsg(document.getElementById('cfMsg'));

    const fields = ['cfName','cfId','cfEmail','cfSubject','cfMsg'];
    if (!fields.every(id => document.getElementById(id)?.classList.contains('cf-valid'))) return;

    const btn = document.getElementById('cfSubmitBtn');
    const errEl = document.getElementById('cfError');
    errEl.style.display = 'none';
    btn.disabled = true;
    btn.innerHTML = '<span style="display:inline-block;width:14px;height:14px;border:2px solid rgba(255,255,255,0.4);border-top-color:white;border-radius:50%;animation:spin .7s linear infinite;vertical-align:middle;margin-right:6px;"></span> Sending…';

    try {
        const fd = new FormData();
        fd.append('full_name', document.getElementById('cfName').value.trim());
        fd.append('id_number', document.getElementById('cfId').value.trim());
        fd.append('email',     document.getElementById('cfEmail').value.trim());
        fd.append('subject',   document.getElementById('cfSubject').value);
        fd.append('message',   document.getElementById('cfMsg').value.trim());

        const res  = await fetch('phpmailer/contact_handler.php', { method: 'POST', body: fd });
        const data = await res.json();

        if (data.ok) {
            document.getElementById('cfForm').style.display = 'none';
            document.getElementById('cfSuccess').style.display = 'block';
        } else {
            errEl.textContent = data.msg || 'Something went wrong. Please try again.';
            errEl.style.display = 'block';
            btn.disabled = false;
            btn.innerHTML = '<i class="bi bi-send"></i> Send Message';
        }
    } catch (err) {
        errEl.textContent = 'Network error. Please check your connection and try again.';
        errEl.style.display = 'block';
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-send"></i> Send Message';
    }
}
</script>

<!-- ═══════════════════════════════════════════════════════
     ANNOUNCEMENT POP-UP (for guest visitors)
═══════════════════════════════════════════════════════ -->
<div class="modal-overlay" id="anOverlay" role="dialog" aria-modal="true" aria-label="Announcement">
    <div class="an-modal">
        <div class="an-head">
            <button class="an-close" id="anClose" aria-label="Close"><i class="bi bi-x"></i></button>
            <div class="an-icon"><i class="bi bi-megaphone-fill"></i></div>
            <div class="an-eyebrow">Announcement</div>
            <h3 class="an-title" id="anTitle"></h3>
        </div>
        <div class="an-body">
            <div class="an-date"><i class="bi bi-calendar3"></i> <span id="anDate"></span></div>
            <div class="an-message" id="anMessage"></div>
        </div>
        <div class="an-foot">
            <span class="an-count" id="anCount"></span>
            <button class="an-btn" id="anBtn"><i class="bi bi-check2"></i> <span id="anBtnLbl">Got it</span></button>
        </div>
    </div>
</div>

<script>
(function () {
    const announcements = <?= json_encode($announcements, JSON_UNESCAPED_UNICODE) ?>;
    if (!Array.isArray(announcements) || announcements.length === 0) return;

    const STORE_KEY = 'aicare_dismissed_announcements';
    function getDismissed() {
        try { return JSON.parse(localStorage.getItem(STORE_KEY)) || []; }
        catch (e) { return []; }
    }
    function dismissKey(a) { return a.announcement_id + ':' + (a.updated_at || a.created_at || ''); }

    const dismissed = getDismissed();
    const queue = announcements.filter(a => !dismissed.includes(dismissKey(a)));
    if (queue.length === 0) return;

    const overlay = document.getElementById('anOverlay');
    const elTitle = document.getElementById('anTitle');
    const elDate  = document.getElementById('anDate');
    const elMsg   = document.getElementById('anMessage');
    const elCount = document.getElementById('anCount');
    const elBtn   = document.getElementById('anBtn');
    const elBtnLbl= document.getElementById('anBtnLbl');
    let idx = 0;

    function fmtDate(s) {
        const d = new Date((s || '').replace(' ', 'T'));
        if (isNaN(d)) return s || '';
        return d.toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' });
    }

    function render() {
        const a = queue[idx];
        elTitle.textContent = a.title || 'Announcement';
        elDate.textContent  = fmtDate(a.created_at);
        elMsg.textContent   = a.message || '';
        elCount.textContent = queue.length > 1 ? `${idx + 1} of ${queue.length}` : '';
        elBtnLbl.textContent = (idx < queue.length - 1) ? 'Next' : 'Got it';
        elBtn.querySelector('i').className = (idx < queue.length - 1) ? 'bi bi-arrow-right' : 'bi bi-check2';
    }

    function rememberDismiss(a) {
        const list = getDismissed();
        const key = dismissKey(a);
        if (!list.includes(key)) { list.push(key); }
        try { localStorage.setItem(STORE_KEY, JSON.stringify(list)); } catch (e) {}
    }

    function close() {
        overlay.classList.remove('show');
        document.body.style.overflow = '';
    }

    function dismissCurrentAndAdvance() {
        rememberDismiss(queue[idx]);
        if (idx < queue.length - 1) { idx++; render(); }
        else { close(); }
    }

    elBtn.addEventListener('click', dismissCurrentAndAdvance);
    document.getElementById('anClose').addEventListener('click', () => { rememberDismiss(queue[idx]); close(); });
    overlay.addEventListener('click', e => { if (e.target === overlay) { rememberDismiss(queue[idx]); close(); } });
    document.addEventListener('keydown', e => { if (e.key === 'Escape' && overlay.classList.contains('show')) { rememberDismiss(queue[idx]); close(); } });

    render();
    setTimeout(() => { overlay.classList.add('show'); document.body.style.overflow = 'hidden'; }, 600);
})();
</script>
</body>
</html>