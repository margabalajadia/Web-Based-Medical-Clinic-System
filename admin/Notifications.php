<?php
// admin/notifications.php
require_once __DIR__ . '/admin_auth.php';
$current_page = 'notifications';

$user_id = (int)$_SESSION['user_id'];

// ── h() helper — must be defined before any use ──────────────────────────────
if (!function_exists('h')) {
    function h($s): string {
        return htmlspecialchars((string)($s ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}

$base_path = strtok($_SERVER['REQUEST_URI'], '?');
$filter    = $_POST['filter'] ?? $_GET['filter'] ?? 'all';

// ── Mark all as read (POST) ───────────────────────────────────────────────────
if (isset($_POST['mark_all_read'])) {
    mysqli_query($c, "UPDATE notifications SET is_read=1 WHERE user_id=$user_id");
    header('Location: ' . $base_path . '?filter=' . urlencode($filter));
    exit();
}
// ── Mark single as read (POST) ────────────────────────────────────────────────
if (isset($_POST['mark_read'])) {
    $nid = (int)$_POST['mark_read'];
    mysqli_query($c, "UPDATE notifications SET is_read=1 WHERE notification_id=$nid AND user_id=$user_id");
    header('Location: ' . $base_path . '?filter=' . urlencode($filter));
    exit();
}
// ── Delete (POST) ─────────────────────────────────────────────────────────────
if (isset($_POST['delete_notif'])) {
    $nid = (int)$_POST['delete_notif'];
    mysqli_query($c, "DELETE FROM notifications WHERE notification_id=$nid AND user_id=$user_id");
    header('Location: ' . $base_path . '?filter=' . urlencode($filter));
    exit();
}

// ── Check table exists; auto-create if missing ────────────────────────────────
$tbl_check = mysqli_query($c, "SHOW TABLES LIKE 'notifications'");
$has_table = ($tbl_check && mysqli_num_rows($tbl_check) > 0);

if (!$has_table) {
    mysqli_query($c, "
        CREATE TABLE IF NOT EXISTS `notifications` (
          `notification_id`  int(10) UNSIGNED NOT NULL AUTO_INCREMENT,
          `user_id`          int(10) UNSIGNED NOT NULL,
          `type`             enum('appointment','system','alert','message','report') NOT NULL DEFAULT 'system',
          `title`            varchar(200) DEFAULT NULL,
          `message`          text NOT NULL,
          `is_read`          tinyint(1) NOT NULL DEFAULT 0,
          `sender_name`      varchar(200) DEFAULT NULL,
          `sender_email`     varchar(200) DEFAULT NULL,
          `sender_id_number` varchar(50)  DEFAULT NULL,
          `subject`          varchar(200) DEFAULT NULL,
          `created_at`       datetime NOT NULL DEFAULT current_timestamp(),
          PRIMARY KEY (`notification_id`),
          KEY `idx_user_read` (`user_id`, `is_read`),
          KEY `idx_created`   (`created_at`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");
    $has_table = true;
}

// ── Also add missing columns if table already existed without them ────────────
$existing_cols = [];
$col_res = mysqli_query($c, "SHOW COLUMNS FROM notifications");
if ($col_res) {
    while ($col = mysqli_fetch_assoc($col_res)) {
        $existing_cols[] = $col['Field'];
    }
}
$needed_cols = [
    'sender_name'      => "ALTER TABLE notifications ADD COLUMN sender_name      varchar(200) DEFAULT NULL",
    'sender_email'     => "ALTER TABLE notifications ADD COLUMN sender_email     varchar(200) DEFAULT NULL",
    'sender_id_number' => "ALTER TABLE notifications ADD COLUMN sender_id_number varchar(50)  DEFAULT NULL",
    'subject'          => "ALTER TABLE notifications ADD COLUMN subject          varchar(200) DEFAULT NULL",
];
foreach ($needed_cols as $col => $sql) {
    if (!in_array($col, $existing_cols)) {
        mysqli_query($c, $sql);
    }
}

// ── Announcements table — auto-create if missing ──────────────────────────────
$ann_check = mysqli_query($c, "SHOW TABLES LIKE 'announcements'");
if (!($ann_check && mysqli_num_rows($ann_check) > 0)) {
    mysqli_query($c, "
        CREATE TABLE IF NOT EXISTS `announcements` (
          `announcement_id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT,
          `title`           varchar(200) NOT NULL,
          `message`         text NOT NULL,
          `is_published`    tinyint(1) NOT NULL DEFAULT 1,
          `created_by`      int(10) UNSIGNED DEFAULT NULL,
          `created_at`      datetime NOT NULL DEFAULT current_timestamp(),
          `updated_at`      datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
          PRIMARY KEY (`announcement_id`),
          KEY `idx_published` (`is_published`, `created_at`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");
}

// ── Create / Update announcement (POST) ───────────────────────────────────────
if (isset($_POST['ann_save'])) {
    $aid   = (int)($_POST['announcement_id'] ?? 0);
    $title = trim($_POST['ann_title']   ?? '');
    $msg   = trim($_POST['ann_message'] ?? '');
    $pub   = isset($_POST['ann_publish']) ? 1 : 0;

    if ($title !== '' && $msg !== '') {
        if ($aid > 0) {
            $stmt = mysqli_prepare($c, "UPDATE announcements SET title=?, message=?, is_published=? WHERE announcement_id=?");
            if ($stmt) {
                mysqli_stmt_bind_param($stmt, 'ssii', $title, $msg, $pub, $aid);
                mysqli_stmt_execute($stmt);
                mysqli_stmt_close($stmt);
            }
        } else {
            $stmt = mysqli_prepare($c, "INSERT INTO announcements (title, message, is_published, created_by) VALUES (?,?,?,?)");
            if ($stmt) {
                mysqli_stmt_bind_param($stmt, 'ssii', $title, $msg, $pub, $user_id);
                mysqli_stmt_execute($stmt);
                mysqli_stmt_close($stmt);
            }
        }
    }
    header('Location: ' . $base_path . '?filter=announcement');
    exit();
}
// ── Publish / Unpublish announcement (POST) ───────────────────────────────────
if (isset($_POST['ann_toggle'])) {
    $aid = (int)$_POST['ann_toggle'];
    mysqli_query($c, "UPDATE announcements SET is_published = 1 - is_published WHERE announcement_id=$aid");
    header('Location: ' . $base_path . '?filter=announcement');
    exit();
}
// ── Delete announcement (POST) ────────────────────────────────────────────────
if (isset($_POST['ann_delete'])) {
    $aid = (int)$_POST['ann_delete'];
    mysqli_query($c, "DELETE FROM announcements WHERE announcement_id=$aid");
    header('Location: ' . $base_path . '?filter=announcement');
    exit();
}

// ── Load announcements ────────────────────────────────────────────────────────
$announcements      = [];
$announcement_count = 0;
$ann_res = mysqli_query($c, "SELECT * FROM announcements ORDER BY created_at DESC");
if ($ann_res) while ($row = mysqli_fetch_assoc($ann_res)) $announcements[] = $row;
$announcement_count = count($announcements);

$notifications = [];
$unread_count  = 0;
$total_count   = 0;
$message_count = 0;

if ($has_table) {
    $where = "WHERE user_id=$user_id";
    if ($filter === 'unread')  $where .= " AND is_read=0";
    if ($filter === 'read')    $where .= " AND is_read=1";
    if ($filter === 'message') $where .= " AND type='message'";

    $r = mysqli_query($c, "SELECT COUNT(*) AS cnt FROM notifications WHERE user_id=$user_id AND is_read=0");
    if ($r && $x = mysqli_fetch_assoc($r)) $unread_count = (int)$x['cnt'];

    $r = mysqli_query($c, "SELECT COUNT(*) AS cnt FROM notifications WHERE user_id=$user_id");
    if ($r && $x = mysqli_fetch_assoc($r)) $total_count = (int)$x['cnt'];

    $r = mysqli_query($c, "SELECT COUNT(*) AS cnt FROM notifications WHERE user_id=$user_id AND type='message'");
    if ($r && $x = mysqli_fetch_assoc($r)) $message_count = (int)$x['cnt'];

    $res = mysqli_query($c, "SELECT * FROM notifications $where ORDER BY created_at DESC LIMIT 50");
    if ($res) while ($row = mysqli_fetch_assoc($res)) $notifications[] = $row;
}

function notifIcon(string $type): array {
    $icons = [
        'appointment' => ['bi-calendar-plus-fill',        '#1d4ed8', '#dbeafe'],
        'system'      => ['bi-gear-fill',                 '#7f1d1d', '#fef2f2'],
        'alert'       => ['bi-exclamation-triangle-fill', '#92400e', '#fef3c7'],
        'message'     => ['bi-envelope-fill',             '#065f46', '#d1fae5'],
        'report'      => ['bi-file-earmark-text-fill',    '#5b21b6', '#ede9fe'],
    ];
    return $icons[$type] ?? ['bi-bell-fill', '#6b7280', '#f3f4f6'];
}

function timeAgo(string $datetime): string {
    $diff = time() - strtotime($datetime);
    if ($diff < 60)    return 'Just now';
    if ($diff < 3600)  return (int)($diff / 60) . 'm ago';
    if ($diff < 86400) return (int)($diff / 3600) . 'h ago';
    return date('M j, Y · g:i A', strtotime($datetime));
}

// Helper: render a hidden-field POST form button
function postBtn(string $name, $value, string $filter, string $class, string $title, string $icon, string $extra_style = '', string $confirm = ''): string {
    $onclick = $confirm ? "return confirm(" . json_encode($confirm) . ")" : '';
    return '
    <form method="POST" style="display:inline;" onsubmit="' . h($onclick) . '">
        <input type="hidden" name="' . h($name) . '" value="' . h($value) . '">
        <input type="hidden" name="filter" value="' . h($filter) . '">
        <button type="submit" class="' . h($class) . '" title="' . h($title) . '"
                style="font-size:13px;width:32px;height:32px;border:none;cursor:pointer;' . $extra_style . '">
            <i class="bi ' . h($icon) . '"></i>
        </button>
    </form>';
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Admin Portal – Notifications</title>
    <link href="https://cdnjs.cloudflare.com/ajax/libs/bootstrap/5.3.2/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.1/font/bootstrap-icons.css">
    <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="../assets/css/admin-shared.css">
    <link rel="stylesheet" href="../assets/css/responsive.css">
    <style>
        /* ── Tabs ── */
        .notif-tabs {
            display: flex; gap: 0;
            border-bottom: 2px solid #f0f0f0;
            padding: 0 24px;
            overflow-x: auto;
        }
        .notif-tabs::-webkit-scrollbar { height: 3px; }
        .notif-tabs::-webkit-scrollbar-thumb { background: #e5e7eb; border-radius: 10px; }
        .notif-tab {
            padding: 14px 20px; font-size: 13px; font-weight: 600; cursor: pointer;
            border-bottom: 3px solid transparent; margin-bottom: -2px;
            color: var(--text-gray); text-decoration: none;
            transition: color .2s; white-space: nowrap;
        }
        .notif-tab.active { color: var(--primary-color); border-bottom-color: var(--primary-color); }
        .notif-tab:hover  { color: var(--primary-color); }
        .tab-badge {
            display: inline-block; background: var(--primary-color); color: #fff;
            font-size: 10px; border-radius: 10px; padding: 1px 7px; margin-left: 5px;
        }
        .tab-badge.gray { background: #e5e7eb; color: #6b7280; }

        /* ── Notification item ── */
        .notif-item {
            display: flex; align-items: flex-start; gap: 14px;
            padding: 18px 24px; border-bottom: 1px solid #f5f5f5;
            transition: background .15s; position: relative;
            cursor: pointer;
        }
        .notif-item:last-child { border-bottom: none; }
        .notif-item:hover { background: #fafafa; }
        .notif-item.unread { background: #fffbfb; }
        .notif-item.unread:hover { background: var(--primary-soft); }

        .unread-dot {
            width: 8px; height: 8px; border-radius: 50%;
            background: var(--primary-color); flex-shrink: 0; margin-top: 7px;
        }
        .read-spacer { width: 8px; flex-shrink: 0; }

        .notif-icon-wrap {
            width: 42px; height: 42px; border-radius: 11px;
            display: flex; align-items: center; justify-content: center;
            font-size: 17px; flex-shrink: 0;
        }

        .notif-body { flex: 1; min-width: 0; }
        .notif-title {
            font-size: 13px; font-weight: 600; color: var(--text-dark);
            margin-bottom: 2px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
        }
        .notif-item.unread .notif-title { color: var(--primary-color); }
        .notif-preview {
            font-size: 12px; color: var(--text-gray); line-height: 1.5;
            display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical;
            overflow: hidden;
        }
        .notif-time {
            font-size: 11px; color: #9ca3af; margin-top: 5px;
            display: flex; align-items: center; gap: 4px;
        }

        .notif-actions {
            display: flex; gap: 4px; flex-shrink: 0;
            opacity: 0; transition: opacity .2s;
        }
        .notif-item:hover .notif-actions { opacity: 1; }

        /* ── Detail panel (slide in) ── */
        .detail-backdrop {
            display: none; position: fixed; inset: 0;
            background: rgba(0,0,0,.35); z-index: 1040;
            backdrop-filter: blur(2px);
        }
        .detail-backdrop.show { display: block; }

        .detail-panel {
            position: fixed; top: 0; right: -520px;
            width: 100%; max-width: 500px; height: 100%;
            background: #fff; z-index: 1050;
            box-shadow: -8px 0 40px rgba(0,0,0,.12);
            transition: right .28s cubic-bezier(.4,0,.2,1);
            display: flex; flex-direction: column;
            border-left: 1px solid #f0f0f0;
        }
        .detail-panel.show { right: 0; }

        .detail-header {
            padding: 20px 24px 16px;
            border-bottom: 1px solid #f0f0f0;
            display: flex; align-items: center; gap: 12px;
            flex-shrink: 0;
        }
        .detail-close {
            width: 32px; height: 32px; border-radius: 8px;
            background: #f3f4f6; border: none;
            display: flex; align-items: center; justify-content: center;
            font-size: 15px; color: var(--text-gray);
            cursor: pointer; margin-left: auto; flex-shrink: 0;
            transition: background .15s;
        }
        .detail-close:hover { background: #e5e7eb; }

        .detail-body { flex: 1; overflow-y: auto; padding: 20px 24px; }
        .detail-body::-webkit-scrollbar { width: 5px; }
        .detail-body::-webkit-scrollbar-thumb { background: #e5e7eb; border-radius: 10px; }

        .detail-field { margin-bottom: 16px; }
        .detail-label {
            font-size: 10px; font-weight: 700; text-transform: uppercase;
            letter-spacing: .05em; color: #9ca3af; margin-bottom: 4px;
        }
        .detail-value { font-size: 13px; color: var(--text-dark); font-weight: 500; }
        .detail-value a { color: var(--primary-color); text-decoration: none; }
        .detail-value a:hover { text-decoration: underline; }

        .detail-message-box {
            background: #f9fafb;
            border-left: 3px solid var(--primary-color);
            border-radius: 0 8px 8px 0;
            padding: 14px 16px;
            font-size: 13px; color: #374151;
            line-height: 1.7; white-space: pre-wrap;
            word-break: break-word;
        }

        .detail-footer {
            padding: 16px 24px;
            border-top: 1px solid #f0f0f0;
            display: flex; gap: 8px;
            flex-shrink: 0;
        }

        /* ── Empty state ── */
        .empty-notif {
            padding: 80px 30px; text-align: center; color: var(--text-gray);
        }
        .empty-notif i {
            font-size: 52px; opacity: .2; display: block; margin-bottom: 14px;
        }
        .empty-notif p { font-size: 14px; margin: 0; }

        /* ── Sender chip (for message-type items) ── */
        .sender-chip {
            display: inline-flex; align-items: center; gap: 6px;
            background: #f0fdf4; border: 1px solid #bbf7d0;
            border-radius: 20px; padding: 3px 10px;
            font-size: 11px; color: #15803d; font-weight: 600;
        }

        @media (max-width: 600px) {
            .detail-panel { max-width: 100%; }
        }
    </style>
</head>
<body>

<?php include __DIR__ . '/../assets/includes/sidebar.php'; ?>

<main class="main-content">

    <!-- Page header -->
    <div class="page-header">
        <div>
            <h2>
                Notifications
                <?php if ($unread_count > 0): ?>
                <span style="font-size:16px;background:var(--primary-color);color:#fff;border-radius:20px;padding:2px 10px;margin-left:6px;vertical-align:middle;">
                    <?= $unread_count ?>
                </span>
                <?php endif; ?>
            </h2>
            <p class="sub-label"><?= number_format($total_count) ?> total notification<?= $total_count !== 1 ? 's' : '' ?></p>
        </div>
        <div style="display:flex;align-items:center;gap:10px;">
            <?php if ($filter === 'announcement'): ?>
            <button type="button" class="btn-primary-custom" style="font-size:13px;" onclick="openAnnModal()">
                <i class="bi bi-megaphone"></i> New Announcement
            </button>
            <?php endif; ?>
            <?php if ($unread_count > 0): ?>
            <form method="POST" style="display:inline;">
                <input type="hidden" name="mark_all_read" value="1">
                <input type="hidden" name="filter" value="<?= h($filter) ?>">
                <button type="submit" class="btn-outline-custom" style="font-size:13px;padding:7px 14px;border:none;cursor:pointer;">
                    <i class="bi bi-check2-all"></i> Mark all read
                </button>
            </form>
            <?php endif; ?>
        </div>
    </div>

    <div class="card-box">

        <!-- Tabs -->
        <div class="notif-tabs">
            <a href="?filter=all"     class="notif-tab <?= $filter === 'all'     ? 'active' : '' ?>">
                All <span class="tab-badge gray"><?= $total_count ?></span>
            </a>
            <a href="?filter=unread"  class="notif-tab <?= $filter === 'unread'  ? 'active' : '' ?>">
                Unread
                <?php if ($unread_count > 0): ?>
                <span class="tab-badge"><?= $unread_count ?></span>
                <?php endif; ?>
            </a>
            <a href="?filter=message" class="notif-tab <?= $filter === 'message' ? 'active' : '' ?>">
                <i class="bi bi-envelope" style="font-size:12px;"></i> Contact Messages
                <?php if ($message_count > 0): ?>
                <span class="tab-badge gray"><?= $message_count ?></span>
                <?php endif; ?>
            </a>
            <a href="?filter=read"    class="notif-tab <?= $filter === 'read'    ? 'active' : '' ?>">
                Read
            </a>
            <a href="?filter=announcement" class="notif-tab <?= $filter === 'announcement' ? 'active' : '' ?>">
                <i class="bi bi-megaphone" style="font-size:12px;"></i> Announcements
                <?php if ($announcement_count > 0): ?>
                <span class="tab-badge gray"><?= $announcement_count ?></span>
                <?php endif; ?>
            </a>
        </div>

        <!-- List -->
        <?php if ($filter === 'announcement'): ?>
            <?php if (empty($announcements)): ?>
                <div class="empty-notif">
                    <i class="bi bi-megaphone"></i>
                    <p style="font-size:15px;font-weight:600;margin-bottom:6px;">No announcements yet</p>
                    <p>Create one to show it as a pop-up on the landing page.</p>
                </div>
            <?php else: ?>
                <?php foreach ($announcements as $a):
                    $aid       = (int)$a['announcement_id'];
                    $is_pub    = (int)$a['is_published'] === 1;
                    $apreview  = str_replace(["\n", "\r"], ' ', $a['message'] ?? '');
                ?>
                <div class="notif-item" style="cursor:default;">
                    <div class="read-spacer"></div>
                    <div class="notif-icon-wrap" style="background:#fef3c7;color:#92400e;">
                        <i class="bi bi-megaphone-fill"></i>
                    </div>
                    <div class="notif-body">
                        <div class="notif-title">
                            <?= h($a['title']) ?>
                            <span class="status-badge <?= $is_pub ? 'badge-active' : 'badge-inactive' ?>" style="margin-left:6px;">
                                <?= $is_pub ? 'Published' : 'Draft' ?>
                            </span>
                        </div>
                        <div class="notif-preview"><?= h($apreview) ?></div>
                        <div class="notif-time">
                            <i class="bi bi-clock" style="font-size:10px;"></i>
                            <?= timeAgo($a['created_at']) ?>
                        </div>
                    </div>
                    <div class="notif-actions" style="opacity:1;">
                        <button type="button" class="btn-icon edit" title="Edit"
                                style="font-size:13px;width:32px;height:32px;cursor:pointer;"
                                data-id="<?= $aid ?>"
                                data-title="<?= h($a['title']) ?>"
                                data-message="<?= h($a['message']) ?>"
                                data-pub="<?= $is_pub ? '1' : '0' ?>"
                                onclick="openAnnModalFromBtn(this)">
                            <i class="bi bi-pencil"></i>
                        </button>
                        <?= postBtn('ann_toggle', $aid, 'announcement', 'btn-icon view', $is_pub ? 'Unpublish' : 'Publish', $is_pub ? 'bi-eye-slash' : 'bi-send') ?>
                        <?= postBtn('ann_delete', $aid, 'announcement', 'btn-icon del', 'Delete', 'bi-trash', '', 'Delete this announcement?') ?>
                    </div>
                </div>
                <?php endforeach; ?>
            <?php endif; ?>
        <?php elseif (empty($notifications)): ?>
            <div class="empty-notif">
                <i class="bi bi-bell-slash"></i>
                <p style="font-size:15px;font-weight:600;margin-bottom:6px;">No notifications</p>
                <p>You're all caught up!</p>
            </div>
        <?php else: ?>
            <?php foreach ($notifications as $n):
                $is_unread  = !(bool)$n['is_read'];
                $type       = $n['type'] ?? 'system';
                $is_contact = ($type === 'message' && !empty($n['sender_email']));
                [$icon, $icon_color, $icon_bg] = notifIcon($type);

                $preview = $n['message'] ?? '';
                if ($is_contact && !empty($n['subject'])) {
                    $preview = $n['subject'] . ' — ' . ($n['message'] ?? '');
                }
                $preview = str_replace(["\n", "\r"], ' ', $preview);

                $da_title   = h($n['title']            ?? '');
                $da_message = h($n['message']          ?? '');
                $da_sname   = h($n['sender_name']      ?? '');
                $da_semail  = h($n['sender_email']     ?? '');
                $da_sid     = h($n['sender_id_number'] ?? '');
                $da_subject = h($n['subject']          ?? '');
                $da_time    = h(date('F j, Y · g:i A', strtotime($n['created_at'])));
                $nid        = (int)$n['notification_id'];
            ?>
            <div class="notif-item <?= $is_unread ? 'unread' : '' ?>"
                 data-id="<?= $nid ?>"
                 data-type="<?= h($type) ?>"
                 data-title="<?= $da_title ?>"
                 data-message="<?= $da_message ?>"
                 data-sender-name="<?= $da_sname ?>"
                 data-sender-email="<?= $da_semail ?>"
                 data-sender-id="<?= $da_sid ?>"
                 data-subject="<?= $da_subject ?>"
                 data-time="<?= $da_time ?>"
                 data-unread="<?= $is_unread ? '1' : '0' ?>"
                 onclick="openDetail(this)">

                <?= $is_unread
                    ? '<div class="unread-dot"></div>'
                    : '<div class="read-spacer"></div>' ?>

                <div class="notif-icon-wrap"
                     style="background:<?= $icon_bg ?>;color:<?= $icon_color ?>;">
                    <i class="bi <?= $icon ?>"></i>
                </div>

                <div class="notif-body">
                    <div class="notif-title">
                        <?php if ($is_contact && !empty($n['sender_name'])): ?>
                            <span class="sender-chip">
                                <i class="bi bi-person-fill" style="font-size:10px;"></i>
                                <?= h($n['sender_name']) ?>
                            </span>
                            &nbsp;
                        <?php endif; ?>
                        <?= h($n['title'] ?? $n['subject'] ?? 'Notification') ?>
                    </div>
                    <div class="notif-preview"><?= h($preview) ?></div>
                    <div class="notif-time">
                        <i class="bi bi-clock" style="font-size:10px;"></i>
                        <?= timeAgo($n['created_at']) ?>
                        <?php if ($is_contact && !empty($n['sender_email'])): ?>
                            &nbsp;·&nbsp;
                            <i class="bi bi-envelope" style="font-size:10px;"></i>
                            <?= h($n['sender_email']) ?>
                        <?php endif; ?>
                    </div>
                </div>

                <!-- Actions (shown on hover) -->
                <div class="notif-actions" onclick="event.stopPropagation();">
                    <?php if ($is_unread): ?>
                        <?= postBtn('mark_read', $nid, $filter, 'btn-icon view', 'Mark as read', 'bi-check2') ?>
                    <?php endif; ?>
                    <?= postBtn('delete_notif', $nid, $filter, 'btn-icon del', 'Delete', 'bi-trash', '', 'Delete this notification?') ?>
                </div>

            </div>
            <?php endforeach; ?>
        <?php endif; ?>

    </div><!-- /.card-box -->

</main>

<!-- ── Detail Side Panel ── -->
<div class="detail-backdrop" id="detailBackdrop" onclick="closeDetail()"></div>

<div class="detail-panel" id="detailPanel">
    <div class="detail-header">
        <div class="notif-icon-wrap" id="dpIcon" style="width:42px;height:42px;border-radius:11px;font-size:18px;"></div>
        <div style="flex:1;min-width:0;">
            <div style="font-size:13px;font-weight:700;color:var(--text-dark);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;" id="dpTitle"></div>
            <div style="font-size:11px;color:#9ca3af;margin-top:2px;" id="dpTime"></div>
        </div>
        <button class="detail-close" onclick="closeDetail()"><i class="bi bi-x"></i></button>
    </div>

    <div class="detail-body">
        <div id="dpSenderSection" style="display:none;">
            <div style="background:#f0fdf4;border:1px solid #bbf7d0;border-radius:12px;padding:16px;margin-bottom:20px;">
                <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:#15803d;margin-bottom:10px;">
                    <i class="bi bi-person-fill"></i> Sender Information
                </div>
                <div class="detail-field" style="margin-bottom:10px;">
                    <div class="detail-label">Full Name</div>
                    <div class="detail-value" id="dpSenderName"></div>
                </div>
                <div class="detail-field" style="margin-bottom:10px;">
                    <div class="detail-label">ID Number</div>
                    <div class="detail-value" id="dpSenderId"></div>
                </div>
                <div class="detail-field" style="margin-bottom:0;">
                    <div class="detail-label">Email Address</div>
                    <div class="detail-value" id="dpSenderEmail"></div>
                </div>
            </div>
        </div>

        <div id="dpSubjectSection" style="display:none;">
            <div class="detail-field">
                <div class="detail-label">Subject</div>
                <div class="detail-value">
                    <span id="dpSubject" style="display:inline-block;background:#fef2f2;color:#991b1b;font-size:12px;font-weight:700;padding:3px 10px;border-radius:20px;"></span>
                </div>
            </div>
        </div>

        <div class="detail-field">
            <div class="detail-label">Message</div>
            <div class="detail-message-box" id="dpMessage"></div>
        </div>
    </div>

    <div class="detail-footer">
        <a id="dpReplyBtn" href="#" class="btn-primary-custom" style="display:none;font-size:13px;padding:8px 16px;text-decoration:none;">
            <i class="bi bi-reply-fill"></i> Reply via Email
        </a>
        <!-- Mark read form (panel footer) -->
        <form method="POST" style="display:inline;" id="dpMarkReadForm">
            <input type="hidden" name="mark_read" id="dpMarkReadInput" value="">
            <input type="hidden" name="filter" value="<?= h($filter) ?>">
            <button type="submit" id="dpMarkReadBtn" class="btn-outline-custom"
                    style="font-size:13px;padding:8px 16px;border:none;cursor:pointer;display:none;">
                <i class="bi bi-check2"></i> Mark as Read
            </button>
        </form>
        <!-- Delete form (panel footer) -->
        <form method="POST" style="display:inline;" id="dpDeleteForm"
              onsubmit="return confirm('Delete this notification?')">
            <input type="hidden" name="delete_notif" id="dpDeleteInput" value="">
            <input type="hidden" name="filter" value="<?= h($filter) ?>">
            <button type="submit" class="btn-outline-custom"
                    style="font-size:13px;padding:8px 16px;border:none;cursor:pointer;color:#dc2626;border-color:#fca5a5;">
                <i class="bi bi-trash"></i>
            </button>
        </form>
    </div>
</div>

<!-- ── Announcement Create / Edit Modal ── -->
<div class="modal fade" id="annModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-dialog-centered">
        <div class="modal-content" style="border:none;border-radius:14px;overflow:hidden;">
            <form method="POST">
                <div class="modal-header">
                    <h5 class="modal-title" id="annModalTitle"><i class="bi bi-megaphone"></i> New Announcement</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body" style="padding:22px 24px;">
                    <input type="hidden" name="announcement_id" id="annId" value="">
                    <div class="mb-3">
                        <label class="form-label" for="annTitle">Title</label>
                        <input type="text" name="ann_title" id="annTitle" class="form-control" maxlength="200" required
                               placeholder="e.g. Clinic closed on June 12">
                    </div>
                    <div class="mb-3">
                        <label class="form-label" for="annMessage">Message</label>
                        <textarea name="ann_message" id="annMessage" class="form-control" rows="5" required
                                  placeholder="Write the announcement guests will see on the landing page…"></textarea>
                    </div>
                    <div class="form-check form-switch">
                        <input class="form-check-input" type="checkbox" name="ann_publish" id="annPublish" value="1" checked>
                        <label class="form-check-label" for="annPublish" style="font-size:13px;color:var(--text-gray);">
                            Publish now &mdash; show as a pop-up on the landing page
                        </label>
                    </div>
                </div>
                <div class="modal-footer" style="border:none;padding:0 24px 22px;">
                    <button type="button" class="btn-outline-custom" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" name="ann_save" value="1" class="btn-primary-custom">
                        <i class="bi bi-check2"></i> Save
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>

<script src="https://cdnjs.cloudflare.com/ajax/libs/bootstrap/5.3.2/js/bootstrap.bundle.min.js"></script>
<script>
const filter = <?= json_encode($filter) ?>;

// ── Announcement modal ──
function annModal() {
    return bootstrap.Modal.getOrCreateInstance(document.getElementById('annModal'));
}
function openAnnModal() {
    document.getElementById('annModalTitle').innerHTML = '<i class="bi bi-megaphone"></i> New Announcement';
    document.getElementById('annId').value      = '';
    document.getElementById('annTitle').value   = '';
    document.getElementById('annMessage').value = '';
    document.getElementById('annPublish').checked = true;
    annModal().show();
}
function openAnnModalFromBtn(btn) {
    document.getElementById('annModalTitle').innerHTML = '<i class="bi bi-pencil"></i> Edit Announcement';
    document.getElementById('annId').value      = btn.dataset.id;
    document.getElementById('annTitle').value   = btn.dataset.title;
    document.getElementById('annMessage').value = btn.dataset.message;
    document.getElementById('annPublish').checked = btn.dataset.pub === '1';
    annModal().show();
}

function openDetail(el) {
    const id          = el.dataset.id;
    const type        = el.dataset.type;
    const title       = el.dataset.title || el.dataset.subject || 'Notification';
    const message     = el.dataset.message;
    const senderName  = el.dataset.senderName  || '';
    const senderEmail = el.dataset.senderEmail || '';
    const senderId    = el.dataset.senderId    || '';
    const subject     = el.dataset.subject     || '';
    const time        = el.dataset.time;
    const isUnread    = el.dataset.unread === '1';
    const isContact   = (type === 'message' && senderEmail !== '');

    const iconMap = {
        appointment: ['bi-calendar-plus-fill',         '#1d4ed8', '#dbeafe'],
        system:      ['bi-gear-fill',                  '#7f1d1d', '#fef2f2'],
        alert:       ['bi-exclamation-triangle-fill',  '#92400e', '#fef3c7'],
        message:     ['bi-envelope-fill',              '#065f46', '#d1fae5'],
        report:      ['bi-file-earmark-text-fill',     '#5b21b6', '#ede9fe'],
    };
    const [iClass, iColor, iBg] = iconMap[type] || ['bi-bell-fill', '#6b7280', '#f3f4f6'];
    const dpIcon = document.getElementById('dpIcon');
    dpIcon.style.background = iBg;
    dpIcon.style.color      = iColor;
    dpIcon.innerHTML        = `<i class="bi ${iClass}"></i>`;

    document.getElementById('dpTitle').textContent = title;
    document.getElementById('dpTime').textContent  = time;

    const senderSec = document.getElementById('dpSenderSection');
    if (isContact) {
        senderSec.style.display = 'block';
        document.getElementById('dpSenderName').textContent = senderName  || '—';
        document.getElementById('dpSenderId').textContent   = senderId    || '—';
        document.getElementById('dpSenderEmail').innerHTML  = senderEmail
            ? `<a href="mailto:${senderEmail}">${senderEmail}</a>` : '—';
    } else {
        senderSec.style.display = 'none';
    }

    const subjectSec = document.getElementById('dpSubjectSection');
    if (isContact && subject) {
        subjectSec.style.display = 'block';
        document.getElementById('dpSubject').textContent = subject;
    } else {
        subjectSec.style.display = 'none';
    }

    let displayMsg = message;
    if (isContact) {
        const afterSubject = message.lastIndexOf('\n\n');
        displayMsg = afterSubject > 0
            ? message.slice(afterSubject + 2).trim()
            : message.trim();
    }
    document.getElementById('dpMessage').textContent = displayMsg;

    const replyBtn = document.getElementById('dpReplyBtn');
    if (isContact && senderEmail) {
        const mailSubject = encodeURIComponent('Re: [AI-Care] ' + subject);
        const mailBody    = encodeURIComponent(
            `Hi ${senderName},\n\nThank you for reaching out to PUP AI-Care.\n\n[Your reply here]\n\nBest regards,\nPUP AI-Care Clinic Team`
        );
        replyBtn.href          = `mailto:${senderEmail}?subject=${mailSubject}&body=${mailBody}`;
        replyBtn.style.display = 'inline-flex';
    } else {
        replyBtn.style.display = 'none';
    }

    // Wire up footer POST forms
    document.getElementById('dpMarkReadInput').value = id;
    document.getElementById('dpDeleteInput').value   = id;
    const markReadBtn = document.getElementById('dpMarkReadBtn');
    markReadBtn.style.display = isUnread ? 'inline-block' : 'none';

    // Auto-mark read when opened
    if (isUnread) {
        const fd = new FormData();
        fd.append('mark_read', id);
        fd.append('filter', filter);
        fetch(window.location.pathname, { method: 'POST', body: fd });
        el.classList.remove('unread');
        const dot = el.querySelector('.unread-dot');
        if (dot) { dot.className = 'read-spacer'; dot.style.cssText = 'width:8px;background:none;'; }
        el.dataset.unread = '0';
        markReadBtn.style.display = 'none';
    }

    document.getElementById('detailBackdrop').classList.add('show');
    document.getElementById('detailPanel').classList.add('show');
    document.body.style.overflow = 'hidden';
}

function closeDetail() {
    document.getElementById('detailBackdrop').classList.remove('show');
    document.getElementById('detailPanel').classList.remove('show');
    document.body.style.overflow = '';
}

document.addEventListener('keydown', e => { if (e.key === 'Escape') closeDetail(); });
</script>
</body>
</html>