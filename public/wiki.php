<?php
// DuckFind Wikipedia lookup — a dedicated, clean encyclopedia page, same
// family as define.php (dictionaryapi.dev) and wiby.php (own result format)
// rather than routing wiki pages through read.php's general-purpose
// readability extractor, which is built to fight news-site clutter (ads,
// nav chrome, cookie banners) and isn't tuned for MediaWiki's own markup.
// Wikipedia's REST summary endpoint gives a short, clean lead extract with
// no infoboxes/citations/templates to strip; "read the full article" still
// goes through read.php, reusing its existing extractor rather than
// building a second long-form reader for one site.
require __DIR__ . '/lib.php';
if (!df_rate('search')) df_rate_block();
header('Content-Type: text/html; charset=iso-8859-1');

// Wikimedia's API etiquette (2026 rate-limit policy): an identifying UA with a
// contact URL gets the normal API limits; an unidentified browser UA gets the
// 10 req/min anonymous tier, which a busy hour exhausts (seen 2026-11-12).
define('WIKI_UA', 'DuckFind/1.0 (+' . df_cfg('base_url', 'http://duckfind.com') . '; vintage-browser proxy)');
// Set by wiki_summary()/wiki_resolve() when Wikipedia itself failed (429, 5xx,
// no answer) as opposed to answering "no such article".
$GLOBALS['wiki_upstream_err'] = false;

$q = trim(df_input('q'));

echo page_head(DUCKFIND_NAME . ' - wiki' . ($q !== '' ? ': ' . $q : ''));
echo '<form action="/wiki.php" method="get">' . df_brand_link() . '&nbsp;&nbsp;'
   . 'Wikipedia: <input type="text" name="q" size="24" value="' . e($q) . '">&nbsp;'
   . '<input type="submit" value="Look up"></form><hr>';

if ($q === '') {
    echo '<p>Look up a Wikipedia article and read a clean summary -- no infoboxes, '
       . 'citations, or clutter. Try <tt>!wiki</tt> in the search box.</p>' . page_foot();
    exit;
}

$summary = wiki_summary($q);
// A title that doesn't match exactly (typos, lowercase, a partial phrase)
// 404s the direct summary lookup -- opensearch resolves it to the nearest
// real article title, same forgiving-match spirit as a normal search box,
// before giving up entirely.
if ($summary === null) {
    $resolved = wiki_resolve($q);
    if ($resolved !== null && $resolved !== $q) $summary = wiki_summary($resolved);
}

if ($summary === null && $GLOBALS['wiki_upstream_err']) {
    echo '<p><b>Wikipedia is temporarily unavailable.</b> It is not answering '
       . DUCKFIND_NAME . '&#39;s lookups right now -- please try again in a minute. '
       . '[<a href="/?q=' . e(urlencode($q)) . '">search instead</a>]</p>' . page_foot();
    exit;
}
if ($summary === null) {
    echo '<p>No Wikipedia article found for <b>' . e($q) . '</b>. '
       . '[<a href="/?q=' . e(urlencode($q)) . '">search instead</a>]</p>' . page_foot();
    exit;
}

$title = (string)($summary['title'] ?? $q);
$pageUrl = (string)($summary['content_urls']['desktop']['page'] ?? '');
// signed (lib.php df_readtok): our own result link, like search results, so
// "read the full article" isn't held by the swarm's hourly read budget
$readerUrl = $pageUrl !== '' ? '/read.php?url=' . urlencode($pageUrl) . df_readtok_qs($pageUrl) : '';

echo '<h2>' . e($title) . '</h2>';

if (($summary['type'] ?? '') === 'disambiguation') {
    echo '<p><b>' . e($title) . '</b> could mean more than one thing. '
       . ($readerUrl !== '' ? '<a href="' . e($readerUrl) . '">See the disambiguation page</a> to pick one.'
                             : 'Try a more specific search.') . '</p>';
    echo page_foot();
    exit;
}

if (!empty($summary['thumbnail']['source'])) {
    $thumbUrl = (string)$summary['thumbnail']['source'];
    if (df_page_img_mode($_GET['im'] ?? ($_COOKIE['df_mode'] ?? 'color')) === 'ascii') {
        // the lead image is content, not a list thumbnail: inline it as art
        // (same gated/budgeted/cached path as the reader), else a text link
        $art = df_ascii_inline($thumbUrl);
        echo $art ?? '<p>' . df_ascii_fallback($thumbUrl, $title) . '</p>';
    } else {
        echo '<img src="/img.php?url=' . urlencode($thumbUrl) . '&amp;w=200' . df_theme_qs() . '" '
           . 'width="200" align="right" hspace="12" vspace="4" alt="">';
    }
}
if (!empty($summary['description'])) {
    echo '<p><font size="1" color="' . df_muted_color() . '"><i>' . e((string)$summary['description'])
       . '</i></font></p>';
}
echo '<p>' . nl2br(e((string)($summary['extract'] ?? '')), false) . '</p>';
echo '<br clear="right">';
if ($readerUrl !== '') {
    echo '<p>[<a href="' . e($readerUrl) . '">read the full article</a>]</p>';
}
echo '<p><font size="1">Source: <a href="' . e($pageUrl !== '' ? $pageUrl : 'https://www.wikipedia.org/')
   . '">Wikipedia</a>, CC BY-SA</font></p>';
echo page_foot();

// Fetch the REST summary for an exact (or near-exact) title. Returns the
// decoded JSON object, or null on any 404/failure. Titles with spaces work
// fine URL-encoded; Wikipedia's own endpoint handles the redirect/case
// normalisation for close matches itself.
function wiki_summary(string $title): ?array {
    // exact-case key: lowercasing made "WHO" serve the cached "who"
    // disambiguation page for a week (2026-11-12)
    $key = 'wikisum2:' . $title;
    if (($c = df_cache_get($key, 604800)) !== null) {
        $d = json_decode($c, true);
        return is_array($d) ? ($d ?: null) : null;
    }
    $url = 'https://en.wikipedia.org/api/rest_v1/page/summary/' . rawurlencode(str_replace(' ', '_', $title));
    // test seam: tests/run.php sets $GLOBALS['DF_TEST_HTTP'] instead of the network
    $r = isset($GLOBALS['DF_TEST_HTTP']) ? ($GLOBALS['DF_TEST_HTTP'])($url) : http_get($url, 3000000, WIKI_UA);
    $st = $r === null ? 0 : (int)($r['status'] ?? 200);
    if ($st === 0 || $st === 429 || $st >= 500) { $GLOBALS['wiki_upstream_err'] = true; return null; }
    if ($st >= 400) return null;                      // a real "no such title"
    $j = json_decode($r['body'], true);
    if (!is_array($j) || empty($j['title'])) return null;
    df_cache_put($key, json_encode($j));
    return $j;
}

// Resolve a fuzzy query to the nearest real article title via opensearch, or
// null if nothing matches. Failures aren't cached -- same "never cache a
// miss" rule as map_geocode, so a transient upstream hiccup can't freeze a
// real title as permanently unfindable.
function wiki_resolve(string $q): ?string {
    $url = 'https://en.wikipedia.org/w/api.php?action=opensearch&format=json&limit=1&search=' . urlencode($q);
    $r = isset($GLOBALS['DF_TEST_HTTP']) ? ($GLOBALS['DF_TEST_HTTP'])($url) : http_get_cached($url, 604800, 3000000, WIKI_UA);
    $st = $r === null ? 0 : (int)($r['status'] ?? 200);
    if ($st === 0 || $st === 429 || $st >= 500) { $GLOBALS['wiki_upstream_err'] = true; return null; }
    $j = json_decode($r['body'], true);
    return (is_array($j) && !empty($j[1][0])) ? (string)$j[1][0] : null;
}
