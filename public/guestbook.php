<?php
// DuckFind guestbook — because it isn't the old web without one. Flat-file
// JSONL storage in ../data (outside the web root's reach for parsing, inside
// the repo dir but git-ignored). New entries land in a pending queue and only
// appear after the operator approves them with tools/guestbook.php — no web
// admin, no auth surface, no spam wall.
require __DIR__ . '/lib.php';

define('GB_PENDING',  __DIR__ . '/../data/guestbook-pending.jsonl');
define('GB_APPROVED', __DIR__ . '/../data/guestbook-approved.jsonl');
define('GB_SHOW', 50);            // newest entries shown
define('GB_QUEUE_CAP', 500000);   // pending bytes before we stop taking posts

// Every GET (and a POST's page render) costs a PHP worker; POSTs also have their
// own tighter 'guestbook' limit below.
if (!df_rate('page')) df_rate_block();

header('Content-Type: text/html; charset=iso-8859-1');

$posted = ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' && df_str($_GET['thanks'] ?? '') === '1';
$error  = '';
$name = ''; $msg = '';   // refilled into the form when a post is refused
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    // the hidden "website" field is a honeypot: humans leave it empty, form
    // bots fill every field — those posts are silently accepted and dropped
    $trap = trim(df_str($_POST['website'] ?? ''));
    // df_utf8: the form is posted in the page's iso-8859-1, and a raw latin-1
    // byte (any accented name) made json_encode() below return false -- the
    // entry was silently written as a blank line and lost.
    $name = trim(preg_replace('/[\x00-\x1F\x7F]/', '', df_utf8(df_str($_POST['name'] ?? ''))));
    $msg  = trim(preg_replace('/[\x00-\x08\x0B-\x1F\x7F]/', '', df_utf8(df_str($_POST['msg'] ?? ''))));
    $name = mb_substr($name, 0, 40);
    $msg  = mb_substr($msg, 0, 500);
    if ($name === '' || $msg === '') {
        $error = 'Please fill in both a name and a message.';
    // Checked without consuming: a post refused below (queue full, save error)
    // must not burn one of the visitor's 3 an hour. The slot is taken only once
    // the post is actually accepted (2026-11-12).
    } elseif (!df_rate_ok('guestbook', 3, 3600, false)) {
        $error = 'Too many entries from your address just now - try again later.';
    } elseif (is_file(GB_PENDING) && filesize(GB_PENDING) > GB_QUEUE_CAP) {
        $error = 'The guestbook queue is full at the moment - please try again tomorrow.';
    } elseif ($trap === '') {
        $row = json_encode(['t' => time(), 'name' => $name, 'msg' => $msg]);
        if ($row === false || @file_put_contents(GB_PENDING, $row . "\n", FILE_APPEND | LOCK_EX) === false) {
            $error = 'Sorry, your entry could not be saved - please try again.';
        } else {
            $posted = true;
        }
    } else {
        $posted = true;   // honeypot hit: pretend success, store nothing
    }
    if ($posted) {
        df_rate_ok('guestbook', 3, 3600);   // now take the slot (honeypot hits too)
        // Post/Redirect/Get: a reload of the thank-you page must not post again
        header('Location: /guestbook.php?thanks=1', true, 303);
        exit;
    }
}

echo page_head(DUCKFIND_NAME . ' - guestbook');
echo '<form action="/" method="get">' . df_brand_link() . '&nbsp;&nbsp;'
   . '<input type="text" name="q" size="26">&nbsp;<input type="submit" value="Quack!"></form>';
echo '<h2>Guest<font color="#E88C22">book</font></h2>';
echo '<img src="/duck-guestbook.gif?v=5" alt="' . DUCKFIND_NAME . '" width="187" height="200" align="right" hspace="12" vspace="4">';
echo '<p><font size="1">Sign in from your vintage machine! Say what hardware and browser '
   . 'got you here. Entries appear after a quick review.</font></p>';

if ($posted) {
    echo '<p><b>Thanks for signing!</b> Your entry will appear once it has been reviewed.</p>';
    echo '<br clear="right">';
} else {
    if ($error !== '') echo '<p><font color="#AA0000"><b>' . e($error) . '</b></font></p>';
    echo '<form action="/guestbook.php" method="post">';
    // a refused post keeps what was typed (escaped), instead of a blank form
    echo '<p>Name:<br><input type="text" name="name" size="24" maxlength="40" value="' . e($name) . '"></p>';
    echo '<p>Message (up to 500 characters):<br><textarea name="msg" rows="4" cols="40">' . e($msg) . '</textarea></p>';
    echo '<br clear="right">';
    // honeypot: hidden from humans via HTML 3.2-safe trick (no CSS) — a tiny
    // field with an instruction old and new browsers alike will render but
    // humans are told to skip; bots fill it anyway
    echo '<p><font size="1">Leave this box empty: <input type="text" name="website" size="2"></font></p>';
    echo '<p><input type="submit" value="Sign the guestbook"></p>';
    echo '</form>';
}

echo '<hr>';
$lines = is_file(GB_APPROVED) ? file(GB_APPROVED, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [];
if (!$lines) {
    echo '<p><i>No entries yet - be the first!</i></p>';
} else {
    $entries = array_reverse(array_slice($lines, -GB_SHOW));
    $count = count($entries);
    foreach ($entries as $i => $line) {
        $en = json_decode($line, true);
        if (!is_array($en)) continue;
        echo '<p><b>' . e((string)($en['name'] ?? '?')) . '</b> '
           . '<font size="1" color="' . df_muted_color() . '">'
           . gmdate('Y-m-d', (int)($en['t'] ?? 0)) . '</font><br>'
           . nl2br(e((string)($en['msg'] ?? '')), false) . '</p>';
        if ($i < $count - 1) echo '<hr size="1" width="80%" align="left">';
    }
}
echo page_foot();
