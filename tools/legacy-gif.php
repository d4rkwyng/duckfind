<?php
// Rebuild a transparent logo GIF at an exact display size for old browsers.
//   php tools/legacy-gif.php <in.gif> <out.gif> <width> <height>
// Why: Classilla (and other old Gecko) scale the colour data of a 1-bit-
// transparent GIF with a smoothing filter but the mask with nearest-neighbour;
// the transparent pixels' colour is black, so the sticker's white edge
// is smeared into a dotted grey ring. A file whose pixel size equals the
// <img> width/height is never scaled by the browser, so there is no ring.
// Here the downscale is done once, properly: area average with alpha
// premultiplied, edge pixels matted onto white (the classic page colour), alpha
// thresholded at 50%, transparent key = FFFFFF (never near-black). Opaque
// pixels are held at <= FE so a white body can never be eaten by the key.
if (PHP_SAPI !== 'cli') { exit(1); }        // command-line tool only; tools/ is outside public/
if ($argc !== 5) { fwrite(STDERR, "usage: legacy-gif.php in.gif out.gif width height\n"); exit(2); }
[, $in, $out, $W, $H] = $argv; $W = (int)$W; $H = (int)$H;
if ($W < 1 || $H < 1 || $W > 2048 || $H > 2048) { fwrite(STDERR, "width/height must be 1..2048\n"); exit(2); }
$src = imagecreatefromgif($in);
$sw = imagesx($src); $sh = imagesy($src); $t = imagecolortransparent($src);
$px = [];                                   // [r,g,b,a] per source pixel
for ($y = 0; $y < $sh; $y++) for ($x = 0; $x < $sw; $x++) {
    $i = imagecolorat($src, $x, $y);
    if ($i === $t) { $px[$y][$x] = [0, 0, 0, 0]; continue; }
    $c = imagecolorsforindex($src, $i); $px[$y][$x] = [$c['red'], $c['green'], $c['blue'], 1];
}
$tc = imagecreatetruecolor($W, $H); $mask = [];
$fx = $sw / $W; $fy = $sh / $H;
for ($y = 0; $y < $H; $y++) for ($x = 0; $x < $W; $x++) {
    $x0 = $x * $fx; $x1 = ($x + 1) * $fx; $y0 = $y * $fy; $y1 = ($y + 1) * $fy;
    $r = $g = $b = $a = $area = 0.0;
    for ($sy = (int)floor($y0); $sy < ceil($y1) && $sy < $sh; $sy++) {
        $wy = min($y1, $sy + 1) - max($y0, $sy);
        for ($sx = (int)floor($x0); $sx < ceil($x1) && $sx < $sw; $sx++) {
            $wgt = $wy * (min($x1, $sx + 1) - max($x0, $sx)); $area += $wgt;
            [$pr, $pg, $pb, $pa] = $px[$sy][$sx];
            $r += $wgt * $pa * $pr; $g += $wgt * $pa * $pg; $b += $wgt * $pa * $pb; $a += $wgt * $pa;
        }
    }
    $cov = $a / $area; $mask[$y][$x] = $cov >= 0.5;
    if (!$mask[$y][$x]) { imagesetpixel($tc, $x, $y, 0xFFFFFF); continue; }
    // average opaque colour, then matte the partly covered rest onto white
    $k = (1 - $cov) * 255;
    $cl = fn($v, $m) => (int)min(254, round($v / $area + $m));
    imagesetpixel($tc, $x, $y, ($cl($r, $k) << 16) | ($cl($g, $k) << 8) | $cl($b, $k));
}
imagetruecolortopalette($tc, false, 255);   // 255 colours + 1 key = 256
$pal = imagecreate($W, $H); $map = [];
for ($i = 0, $n = imagecolorstotal($tc); $i < $n; $i++) {
    $c = imagecolorsforindex($tc, $i); $map[$i] = imagecolorallocate($pal, $c['red'], $c['green'], $c['blue']);
}
$key = imagecolorallocate($pal, 255, 255, 255); imagecolortransparent($pal, $key);
for ($y = 0; $y < $H; $y++) for ($x = 0; $x < $W; $x++)
    imagesetpixel($pal, $x, $y, $mask[$y][$x] ? $map[imagecolorat($tc, $x, $y)] : $key);
imagegif($pal, $out);
echo "$out {$W}x{$H}, " . filesize($out) . " bytes\n";
