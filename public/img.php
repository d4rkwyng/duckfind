<?php
// DuckFind image proxy: fetch a modern image (JPEG/PNG/WebP/AVIF...), downscale
// to vintage-friendly dimensions, optionally reduce colour (grayscale or dithered
// black & white), and serve as GIF -- the one format every old browser renders.
require __DIR__ . '/lib.php';

define('IMG_MAX_H', (int)df_cfg('img_max_h', 600));

// blank gif rather than an HTML 429 (not a source failure). no-store: a blank
// the browser kept for 15 min would outlast the 60 s window and leave this
// image missing on every reload long after the visitor stopped tripping it.
if (!df_rate('img')) { img_blank(0); }

$url  = df_input('url');
$mode = df_img_mode($_GET['im'] ?? 'color');   // 'ascii' is a page mode, never a GIF one: -> color
$defW = (int)df_cfg('img_max_w', 480);
$w    = (int)($_GET['w'] ?? $defW);
// Snap to a small preset set: the cache key includes $w, so allowing all 721
// integers 80-800 would let one image mint hundreds of cache files via ?w=N.
if ($w < 80 || $w > 800) { $w = $defW; }
else { $presets = [88, 160, 240, 320, 480, 600, 800];
       usort($presets, fn($a, $b) => abs($a - $w) <=> abs($b - $w)); $w = $presets[0]; }
$year = preg_replace('/\D/', '', df_str($_GET['year'] ?? ''));
// c=1 (news thumbnails): centre-crop to a fixed 4:3 box, $w wide, so every row
// lines up whatever the source's shape (2026-11-12)
$crop = ($_GET['c'] ?? '') === '1';

// not a fetchable URL: blank, but no negative-cache write (nothing was fetched,
// and junk input would otherwise mint a cache file per distinct value)
if (!preg_match('#^https?://#i', $url)) { img_blank(); }

// serve from cache if we've already converted this exact url+mode+width+era
// img3 (2026-11-12): resampled downscale, Atkinson 1-bit, undithered colour.
// img2: transparent images are composited onto the page background since
// 2026-11-12 (was black), so the theme is part of the key and old entries retire.
$bgDark = df_asset_dark();   // th= from the URL (cache key), else the cookie
$ckey = "img3:$mode:$w" . ($crop ? 'c' : '') . ':' . ($bgDark ? 'd' : 'l') . ":$year:$url";
if (($hit = df_cache_get($ckey, 604800)) !== null) {   // 7-day image cache
    header('Content-Type: image/gif');
    img_cache_headers();
    echo $hit; exit;
}
// short negative cache: a dead/blocked source served a blank recently — skip the
// refetch (a transient failure clears in 15 min; a real dead image stays blank
// but never re-hammers the origin per viewer)
// Keyed by era too: a throttled Wayback fetch must not blank the live image
// (or another year's copy) of the same URL, and vice versa.
if (df_cache_get(df_imgfail_key($url, $year), 900) !== null) { img_blank(); }

// From here on this does a real fetch and a GD decode -- gate it (see
// lib.php). A real browser's <img> tag already carries the cookie set by the
// page that embedded it, so this round-trips invisibly (same as pdf.php's
// gif=1 sub-request). Cache hits above stay ungated.
df_require_browser_proof();

// Shared fetch -> validate -> decode (lib.php df_img_load): the SSRF-checked
// fetch (or Wayback's era-correct copy), the img_fetch_cap byte cap, the
// image/* type check and the 12 MP decompression-bomb guard. Failures are
// negative-cached there.
$src = df_img_load($url, $year);
if ($src === null) { img_fail(); }
// a 1x1 tracker or a sliver is not a picture: treat as a failure (the tile)
if (imagesx($src) < 16 || imagesy($src) < 16) { unset($src); img_fail(); }

$sw = imagesx($src); $sh = imagesy($src);
if ($crop) {
    // largest 4:3 rectangle in the middle of the source, resampled to $w x 3/4 $w
    $tw = $w; $th = (int)round($w * 3 / 4);
    [$cx, $cy, $cw, $ch] = df_crop_43($sw, $sh);
    $img = imagecreatetruecolor($tw, $th);
    imagealphablending($img, false); imagesavealpha($img, true);
    imagefill($img, 0, 0, imagecolorallocatealpha($img, 0, 0, 0, 127));
    imagecopyresampled($img, $src, 0, 0, $cx, $cy, $tw, $th, $cw, $ch);
    unset($src);
    $scale = 1; $src = $img;
}
$scale = min(1, $w / max(1, $sw), IMG_MAX_H / max(1, $sh));
if ($crop) $scale = 1;
if ($scale < 1) {
    // bilinear is visually indistinguishable from bicubic at these output sizes
    // and much cheaper on the single vCPU
    $img = df_img_resize($src, (int)round($sw * $scale), (int)round($sh * $scale));
    unset($src);
} else {
    $img = $src;
}

// Flatten any transparency onto the page background before palette
// conversion: GIF output here carries no alpha, so a transparent PNG (logos,
// diagrams, formula images) came out on solid black (2026-11-12). Done after
// the downscale (imagescale keeps alpha) so a large image isn't copied twice.
$img = img_flatten($img, $bgDark ? [0x28, 0x2A, 0x36] : [255, 255, 255]);

if ($mode === 'gray') {
    imagefilter($img, IMG_FILTER_GRAYSCALE);
    if (imageistruecolor($img)) imagetruecolortopalette($img, false, 64);   // 64-gray palette
} elseif ($mode === 'bw') {
    $img = df_img_1bit($img, -12);                      // pure black/white, Atkinson (lib.php)
} else {
    // small images (feed thumbnails etc.) don't need a full palette — 64
    // colours is visually identical at that size and ~30% fewer bytes,
    // which matters on dial-up. 256, not 255, on the larger-image side: GIF's
    // real palette limit, free (same LZW code size either way).
    // No dithering (2026-11-12): Floyd-Steinberg noise defeats GIF's LZW, so an
    // undithered palette is ~20% smaller (30-50% on screenshots and logos) and
    // doesn't get dithered a second time by 8-bit browsers.
    if (imageistruecolor($img)) imagetruecolortopalette($img, false, $w <= 160 ? 64 : 256);
}

ob_start();
imagegif($img);
$gif = ob_get_clean();
unset($img);

df_cache_put($ckey, $gif);
header('Content-Type: image/gif');
img_cache_headers();
echo $gif;
exit;

// Copy $im onto an opaque canvas of colour $rgb. Truecolor sources with an
// alpha channel and palette sources with a transparent index both end up
// composited; fully opaque images come out unchanged.
function img_flatten(GdImage $im, array $rgb): GdImage {
    $w = imagesx($im); $h = imagesy($im);
    $out = imagecreatetruecolor($w, $h);
    imagefill($out, 0, 0, imagecolorallocate($out, $rgb[0], $rgb[1], $rgb[2]));
    imagealphablending($out, true);
    imagecopy($out, $im, 0, 0, 0, 0, $w, $h);
    return $out;
}

// Both Cache-Control (HTTP/1.1) and Expires (HTTP/1.0-era browsers, which
// ignore Cache-Control) — so vintage clients actually cache images instead of
// refetching one per pageview.
function img_cache_headers(int $secs = 86400): void {
    header('Expires: ' . gmdate('D, d M Y H:i:s', time() + $secs) . ' GMT');
    header('Cache-Control: public, max-age=' . $secs);
}

// A fetch/decode failure: negative-cache this source URL ~15 min so a popular
// cached article doesn't refetch a dead image (up to 8 MB, 12 s) per viewer,
// then serve the blank.
function img_fail(): void {
    global $url, $year;
    if (!empty($url)) df_cache_put(df_imgfail_key($url, (string)($year ?? '')), '1');
    img_blank();
}

// 1x1 transparent GIF so broken refs degrade invisibly on old browsers.
// $secs = 0 for a transient refusal (rate limit) that must not be cached.
function img_blank(int $secs = 900): void {
    // ph=<source name> (news thumbnails): a grey tile with the source's name
    // instead of an invisible pixel, so a story whose picture failed still
    // has a placeholder (2026-11-12)
    if (isset($_GET['ph']) && ($ph = img_placeholder(df_ph_label(df_str($_GET['ph'])), $secs > 0 ? img_tile_icon() : null)) !== null) {
        header('Content-Type: image/gif');
        if ($secs > 0) img_cache_headers($secs);
        else { header('Cache-Control: no-store'); header('Expires: 0'); }
        echo $ph;
        exit;
    }
    $im = imagecreate(1, 1);
    $bg = imagecolorallocate($im, 255, 255, 255);
    imagecolortransparent($im, $bg);
    header('Content-Type: image/gif');
    if ($secs > 0) {
        img_cache_headers($secs);
    } else {
        header('Cache-Control: no-store');
        header('Expires: 0');                // HTTP/1.0 browsers ignore Cache-Control
    }
    imagegif($im);
    unset($im);
    exit;
}

// The source site's icon for the tile (fh=<host>&ft=<df_fav_token>), as a 32px
// GIF, or null. Only hosts duckfind linked (token-bound, like fav.php); the icon
// is fetched at most once a day per host and cached 30 days (df_fav_icon).
function img_tile_icon(): ?string {
    $host = strtolower(df_str($_GET['fh'] ?? ''));
    if (!preg_match('/^[a-z0-9.-]{1,253}$/', $host) || strpos($host, '.') === false
        || !hash_equals(df_fav_token($host), df_str($_GET['ft'] ?? ''))) return null;
    return df_fav_icon($host, 32, df_img_mode($_GET['im'] ?? 'color'), df_asset_dark());
}

// An 88x66 tile: the site's icon (when there is one) above its name, else the
// name alone, centred in GD's built-in font and wrapped on spaces.
// Quiet on purpose (2026-11-14, user report: the tiles weighed as much as photos):
// a pale fill just off the page background, a small 20px icon faded halfway
// into it and the name in a light grey, so it reads as an empty slot. The box
// stays 88x66 (2026-11-12: every row's picture the same size). Black and
// white has no pale grey: a white tile with a dotted outline instead.
function img_placeholder(string $label, ?string $icon = null): ?string {
    $tw = 88; $th = 66; $is = 20;
    $ic = $icon !== null ? @imagecreatefromstring($icon) : false;
    $im = $ic !== false ? imagecreatetruecolor($tw, $th) : imagecreate($tw, $th);
    $dark = df_asset_dark();
    $bw = df_img_mode($_GET['im'] ?? 'color') === 'bw';
    [$bgc, $fgc] = $bw ? [[255, 255, 255], [0, 0, 0]] : ($dark ? [[48, 50, 64], [104, 110, 140]] : [[244, 244, 244], [168, 168, 168]]);
    $bg = imagecolorallocate($im, ...$bgc);
    $fg = imagecolorallocate($im, ...$fgc);
    imagefill($im, 0, 0, $bg);   // truecolor canvas (icon tile) has no implicit background
    if ($bw) {   // dotted outline: every other pixel
        for ($x = 0; $x < $tw; $x += 2) { imagesetpixel($im, $x, 0, $fg); imagesetpixel($im, $x, $th - 1, $fg); }
        for ($y = 0; $y < $th; $y += 2) { imagesetpixel($im, 0, $y, $fg); imagesetpixel($im, $tw - 1, $y, $fg); }
    }
    $font = 2;   // GD's small font: the name is a caption, not a headline
    $cw = imagefontwidth($font); $ch = imagefontheight($font);
    $lines = array_slice(df_tile_lines($label, intdiv($tw - 6, $cw)), 0, $ic !== false ? 2 : 3);
    $block = count($lines) * $ch + ($ic !== false ? $is + 4 : 0);
    $y = intdiv($th - $block, 2);
    if ($ic !== false) {   // the icon scaled to 20px and faded into the fill, above the name
        $sm = imagecreatetruecolor($is, $is);
        imagefill($sm, 0, 0, imagecolorallocate($sm, ...$bgc));
        imagecopyresampled($sm, $ic, 0, 0, 0, 0, $is, $is, imagesx($ic), imagesy($ic));
        imagecopymerge($im, $sm, intdiv($tw - $is, 2), $y, 0, 0, $is, $is, $bw ? 100 : 55);
        $y += $is + 4;
    }
    foreach ($lines as $ln) {
        imagestring($im, $font, intdiv($tw - strlen($ln) * $cw, 2), $y, $ln, $fg);
        $y += $ch;
    }
    if ($ic !== false) imagetruecolortopalette($im, false, 64);
    ob_start(); imagegif($im); return (string)ob_get_clean();
}
