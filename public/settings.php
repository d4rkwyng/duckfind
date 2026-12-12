<?php
// DuckFind display settings — persist image + colour preferences in a cookie
// so they stick site-wide (e.g. a 1-bit compact Mac can default to dithered B&W).
require __DIR__ . '/lib.php';
if (!df_rate('page')) df_rate_block();   // site-wide cheap-page floor (see config.example.php)

if (isset($_GET['save'])) {
    $img   = (($_GET['images'] ?? '1') === '0') ? '0' : '1';
    $mode  = df_page_img_mode($_GET['mode'] ?? '');
    $theme = (($_GET['theme'] ?? '') === 'dark') ? 'dark' : 'light';
    $text  = (($_GET['text'] ?? '') === 'large') ? 'large' : 'normal';
    $width = in_array($_GET['width'] ?? '', ['wide', 'narrow', 'hand'], true) ? (string)$_GET['width'] : 'auto';
    $exp   = time() + 31536000;   // 1 year
    setcookie('df_img',   $img,   ['expires' => $exp, 'path' => '/', 'samesite' => 'Lax']);
    setcookie('df_mode',  $mode,  ['expires' => $exp, 'path' => '/', 'samesite' => 'Lax']);
    setcookie('df_theme', $theme, ['expires' => $exp, 'path' => '/', 'samesite' => 'Lax']);
    setcookie('df_text',  $text,  ['expires' => $exp, 'path' => '/', 'samesite' => 'Lax']);
    // auto = no cookie: the width is guessed from the browser each visit
    setcookie('df_width', $width === 'auto' ? '' : $width, ['expires' => $width === 'auto' ? 1 : $exp, 'path' => '/', 'samesite' => 'Lax']);
    header('Location: /settings.php?saved=1', true, 302);
    exit;
}

header('Content-Type: text/html; charset=iso-8859-1');
$img   = $_COOKIE['df_img']   ?? '1';
$mode  = $_COOKIE['df_mode']  ?? 'color';
$theme = $_COOKIE['df_theme'] ?? 'light';
$text  = $_COOKIE['df_text']  ?? 'normal';
$width = in_array($_COOKIE['df_width'] ?? '', ['wide', 'narrow', 'hand'], true) ? (string)$_COOKIE['df_width'] : 'auto';
$ck    = fn($cond) => $cond ? ' checked' : '';

echo page_head(DUCKFIND_NAME . ' - display settings');
echo '<form action="/" method="get">' . df_brand_link() . '&nbsp;&nbsp;'
   . '<input type="text" name="q" size="26">&nbsp;<input type="submit" value="Quack!"></form>';
echo '<h2>Display settings</h2>';
echo $theme === 'dark'
   ? '<img src="/duck-settings-off.gif?v=5" alt="' . DUCKFIND_NAME . '" width="192" height="200" align="right" hspace="12" vspace="4">'
   : '<img src="/duck-settings-on.gif?v=5" alt="' . DUCKFIND_NAME . '" width="193" height="200" align="right" hspace="12" vspace="4">';
if (isset($_GET['saved'])) echo '<p><b>Saved.</b> These apply to every page you read.</p>';

echo '<form action="/settings.php" method="get">';
echo '<input type="hidden" name="save" value="1">';

echo '<p><b>Images</b><br>';
echo '<input type="radio" name="images" value="1"' . $ck($img !== '0') . '> Show images (converted to GIF)<br>';
echo '<input type="radio" name="images" value="0"' . $ck($img === '0') . '> Text only (fastest)</p>';

echo '<p><b>Colour</b> <font size="1">(for images)</font><br>';
echo '<input type="radio" name="mode" value="color"' . $ck($mode === 'color') . '> Colour<br>';
echo '<input type="radio" name="mode" value="gray"'  . $ck($mode === 'gray')  . '> Grayscale<br>';
echo '<input type="radio" name="mode" value="bw"'    . $ck($mode === 'bw')    . '> Black &amp; white, dithered <font size="1">(1-bit displays)</font><br>';
echo '<input type="radio" name="mode" value="ascii"' . $ck($mode === 'ascii') . '> ASCII art <font size="1">(browsers with no images: Lynx, MacWeb; '
   . 'article pictures become text, list thumbnails are left out)</font></p>';

echo '<p><b>Theme</b><br>';
echo '<input type="radio" name="theme" value="light"' . $ck($theme !== 'dark') . '> Light <font size="1">(black on white)</font><br>';
echo '<input type="radio" name="theme" value="dark"'  . $ck($theme === 'dark') . '> Dark <font size="1">(light on dark)</font></p>';

echo '<p><b>Text size</b><br>';
echo '<input type="radio" name="text" value="large"'  . $ck($text !== 'normal') . '> Larger <font size="1">(easier to read on 800x600 and small screens)</font><br>';
echo '<input type="radio" name="text" value="normal"' . $ck($text === 'normal') . '> Normal</p>';

echo '<p><b>Screen width</b><br>';
echo '<input type="radio" name="width" value="auto"'   . $ck($width === 'auto')   . '> Automatic <font size="1">(guessed from your browser)</font><br>';
echo '<input type="radio" name="width" value="wide"'   . $ck($width === 'wide')   . '> 640 pixels or wider<br>';
echo '<input type="radio" name="width" value="narrow"' . $ck($width === 'narrow') . '> 512 pixels <font size="1">(Mac Plus, SE, Classic)</font><br>';
echo '<input type="radio" name="width" value="hand"'   . $ck($width === 'hand')   . '> Handheld <font size="1">(PDAs and old phones)</font></p>';

// clear moved to right before the submit button: the mascot image is tall
// enough (200px) that clearing after just Images+Colour (or even +Theme)
// still left a real dead gap before the next section -- letting all four
// field groups flow beside it closes that gap, same fix class as
// about.php's Privacy section and guestbook.php earlier today.
echo '<br clear="right">';
echo '<input type="submit" value="Save settings"></form>';
echo '<p><font size="1">Preferences are stored in a cookie on your machine. '
   . 'A page\'s own toolbar links can still override them per-page.</font></p>';
echo page_foot();
