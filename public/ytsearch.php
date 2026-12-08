<?php
// DuckFind YouTube Search -- the !ytsearch shortcut. !watch plays a video you
// already have a link for; this is the missing discovery step -- search
// YouTube and get a plain-HTML results list to click into !watch from.
//
// Runs entirely on THIS host via a local yt-dlp (a lightweight metadata query,
// no video is fetched) -- unlike !watch, it does not touch the transcode
// relay, so search stays available even if that backend is down, and the
// relay stays scoped to transcoding only. Needs yt-dlp installed locally (see
// DUCKFIND_YTDLP_BIN in lib.php); without it the page just says so, like pdf.php without
// poppler.
require __DIR__ . '/lib.php';
header('Content-Type: text/html; charset=iso-8859-1');

const RESULTS_PAGE = 10;   // results per "more" click
const RESULTS_MAX  = 30;   // hard cap -- more than this is just abuse, not browsing

$q = df_input('q');
$n = max(RESULTS_PAGE, min(RESULTS_MAX, (int)($_GET['n'] ?? RESULTS_PAGE)));

// A real query spawns a yt-dlp subprocess (up to 20s, an outbound YouTube
// request from this host) -- gate it like the other expensive pages (see
// lib.php). Before any output, so the gate can still redirect; the landing
// and "not enabled" pages stay ungated.
// 'page' first, for every request including the ungated landing/empty ones:
// the proof gate's cookieless 302 would otherwise go uncounted.
if (!df_rate('page')) df_rate_block();
if ($q !== '' && is_executable(DUCKFIND_YTDLP_BIN)) df_require_browser_proof();

echo page_head(DUCKFIND_NAME . ' - watch search', true);
echo '<form action="/ytsearch.php" method="get">' . df_brand_link() . '&nbsp;&nbsp;'
   . '<input type="text" name="q" size="30" value="' . e($q) . '">&nbsp;'
   . '<input type="submit" value="Search"></form><hr>';

if (!is_executable(DUCKFIND_YTDLP_BIN)) {
    echo '<p><b>Video search is not enabled on this ' . DUCKFIND_NAME . '.</b></p>' . page_foot();
    exit;
}

if ($q === '') {
    echo '<p>Search YouTube and get a plain list back -- click a result to watch it '
       . '(converted for old-machine playback via <tt>!watch</tt>). Try <tt>!ytsearch</tt> '
       . 'in the search box.</p>' . page_foot();
    exit;
}

if (!df_rate('ytsearch')) df_rate_block();

$results = ytsearch_run($q, $n);
if ($results === null) {
    echo '<p><b>Search is unavailable right now.</b> Try again in a moment.</p>' . page_foot();
    exit;
}
if (!$results) {
    echo '<p>No results for <b>' . e($q) . '</b>.</p>' . page_foot();
    exit;
}

echo '<p><b>Results for ' . e($q) . '</b></p>';
$asciiMode = df_page_img_mode($_COOKIE['df_mode'] ?? 'color') === 'ascii';
foreach ($results as $r) {
    $id   = (string)($r['id'] ?? '');
    $vurl = 'https://www.youtube.com/watch?v=' . rawurlencode($id);
    $dur  = (int)($r['duration'] ?? 0);
    $durStr = $dur > 0 ? sprintf('%d:%02d', intdiv($dur, 60), $dur % 60) : '';
    $views = (int)($r['view_count'] ?? 0);
    $viewsStr = $views > 0 ? number_format($views) . ' views' : '';
    $upload = (string)($r['upload_date'] ?? '');
    $dateStr = preg_match('/^(\d{4})(\d{2})(\d{2})$/', $upload, $dm) ? "$dm[1]-$dm[2]-$dm[3]" : '';
    $thumb = 'https://i.ytimg.com/vi/' . rawurlencode($id) . '/mqdefault.jpg';

    // ASCII image mode: no thumbnail cell, same rule as df_river's list
    // thumbnails (a results list of art blocks helps nobody)
    echo '<table cellpadding="4" cellspacing="0"><tr>'
       . ($asciiMode ? '' : '<td valign="top"><a href="/watch.php?url=' . urlencode($vurl) . '">'
       . '<img src="/img.php?url=' . urlencode($thumb) . '&amp;w=160' . df_theme_qs() . '" width="160" border="0" alt=""></a></td>')
       . '<td valign="top"><a href="/watch.php?url=' . urlencode($vurl) . '">' . e((string)($r['title'] ?? '(untitled)')) . '</a><br>'
       . '<font size="1" color="' . df_muted_color() . '">'
       . e((string)($r['channel'] ?? ''))
       . ($durStr !== '' ? ' -- ' . $durStr : '')
       . ($viewsStr !== '' ? ' -- ' . $viewsStr : '')
       . ($dateStr !== '' ? ' -- ' . $dateStr : '')
       . '</font></td></tr></table>';
}
if (count($results) >= $n && $n < RESULTS_MAX) {
    echo '<p>[<a href="/ytsearch.php?q=' . urlencode($q) . '&n=' . ($n + RESULTS_PAGE) . '">more results</a>]</p>';
}
echo page_foot();

// Run yt-dlp's flat-playlist search locally and return [{id,title,duration,
// channel,view_count,upload_date}, ...], or null on failure. --flat-playlist
// avoids per-video extraction (fast, no JS runtime needed); the
// approximate_date extractor-arg adds a (approximate) upload date to those
// same lightweight results without needing the slow per-video fetch.
function ytsearch_run(string $q, int $n): ?array {
    // Same caching discipline as every other outbound lookup in lib.php
    // (http_get_cached, df_feed_items, df_wayback_get, map_geocode) -- without
    // it, this is the one lookup still paying full cost (a 20s subprocess)
    // every single request, including repeats/abuse of the same query.
    $ckey = 'ytsearch:' . $n . ':' . mb_strtolower(trim($q));
    if (($c = df_cache_get($ckey, 600)) !== null) {
        $d = json_decode($c, true);
        return is_array($d) ? $d : null;
    }
    $to = is_executable('/usr/bin/timeout') ? ['/usr/bin/timeout', '20'] : [];
    $cmd = array_merge($to, [DUCKFIND_YTDLP_BIN, '--flat-playlist',
        '--extractor-args', 'youtubetab:approximate_date',
        '-j', 'ytsearch' . $n . ':' . $q]);
    // stderr to /dev/null rather than an undrained pipe (see pdf_run()):
    // enough yt-dlp warnings would fill the pipe buffer and block it.
    $p = @proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
    if (!is_resource($p)) return null;
    $out = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    $rc = proc_close($p);
    if ($out === false) return null;

    $results = [];
    foreach (explode("\n", trim($out)) as $line) {
        if ($line === '') continue;
        $d = json_decode($line, true);
        if (!is_array($d) || empty($d['id'])) continue;
        $results[] = [
            'id' => $d['id'], 'title' => $d['title'] ?? '', 'duration' => $d['duration'] ?? 0,
            'channel' => $d['channel'] ?? $d['uploader'] ?? '', 'view_count' => $d['view_count'] ?? 0,
            'upload_date' => $d['upload_date'] ?? '',
        ];
    }
    // A failed run (non-zero exit: YouTube blocking/throttling, a network
    // error, or 124 = killed by `timeout` mid-output) is an outage, not "no
    // results": with nothing parsed say so, and never cache it -- it used to
    // be cached as an empty list, freezing "No results" onto that query for
    // 10 minutes. Whatever a failed run did print is shown but not cached.
    if ($rc !== 0) return $results ?: null;
    df_cache_put($ckey, json_encode($results));   // cache even an empty result -- a genuine "no results" shouldn't re-run yt-dlp
    return $results;
}
