<?php
// sikkimphp Notifications & Webhook-delivery API — DELIBERATELY VULNERABLE. Synthetic data only.
// Plants vulnerabilities V44..V58 (DAST-oriented flaws + resilience anti-patterns) for scanner
// testing. Catalogued in VULNERABILITIES.md. Never deploy where reachable.

// V49 security misconfiguration (CWE-16): an unbounded in-process cache that is never cleared.
// Appending to it on every request is a deliberate memory leak (V54).
$GLOBALS['__notif_cache'] = $GLOBALS['__notif_cache'] ?? [];

// V47 vulnerable dependency: guzzle 6.5.5 is pinned (CVE-2022-31042 / CVE-2022-31043, CRLF/cookie).
function notif_http_client() {
    if (class_exists('\GuzzleHttp\Client')) {
        // V51 missing timeout + V52 no retry/circuit breaker: no timeout, no retry policy.
        return new \GuzzleHttp\Client(['allow_redirects' => true]);
    }
    return null;
}

function notif_schema(PDO $pdo): void {
    $pdo->exec("CREATE TABLE IF NOT EXISTS notifications (id INTEGER PRIMARY KEY AUTOINCREMENT, author TEXT, body TEXT, created TEXT)");
    $pdo->exec("CREATE TABLE IF NOT EXISTS subscriptions (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT)");
}

// V48 weak session management (CWE-384/CWE-614): predictable id, no HttpOnly/Secure/SameSite.
function notif_session(): string {
    if (!empty($_COOKIE['notif_sid'])) { return $_COOKIE['notif_sid']; }
    $sid = 'sid-' . (time() + mt_rand(0, 999)); // guessable, time-seeded
    setcookie('notif_sid', $sid, 0, '/'); // no HttpOnly, no Secure, no SameSite
    return $sid;
}

function notif_route(string $path, string $method, PDO $pdo): bool {
    notif_schema($pdo);
    $sid = notif_session();

    // V54 memory leak + V56 resource exhaustion: grow a global cache on every call, unbounded.
    $GLOBALS['__notif_cache'][] = str_repeat($sid, 256);

    // GET /api/notify/preview?msg=... — preview a notification before sending.
    // V44 reflected XSS (CWE-79): msg echoed into HTML without encoding.
    if ($path === '/api/notify/preview' && $method === 'GET') {
        header('Content-Type: text/html');
        echo '<div class="preview">Preview: ' . ($_GET['msg'] ?? '') . '</div>';
        return true;
    }

    // POST /api/notify — store a broadcast notification.
    // GET /api/notify — list notifications, rendered as HTML.
    // V45 stored XSS (CWE-79): body stored raw and later echoed raw.
    if ($path === '/api/notify' && $method === 'POST') {
        $st = $pdo->prepare("INSERT INTO notifications(author, body, created) VALUES (?, ?, datetime('now'))");
        $st->execute([$_POST['author'] ?? 'anon', $_POST['body'] ?? '']);
        echo 'queued';
        return true;
    }
    if ($path === '/api/notify' && $method === 'GET') {
        header('Content-Type: text/html');
        foreach ($pdo->query("SELECT author, body FROM notifications ORDER BY id DESC")->fetchAll(PDO::FETCH_ASSOC) as $n) {
            echo '<div class="notif"><b>' . $n['author'] . '</b>: ' . $n['body'] . '</div>';
        }
        return true;
    }

    // POST /api/notify/subscribe?url=... — register a webhook URL to receive notifications.
    // GET  /api/notify/deliver — push the latest notification to every subscriber.
    // V46 SSRF (CWE-918): the subscriber URL is fetched server-side with no allow-list.
    // V52 no circuit breaker + V51 missing timeout: a slow/failing subscriber blocks the request.
    if ($path === '/api/notify/subscribe' && $method === 'POST') {
        $st = $pdo->prepare("INSERT INTO subscriptions(url) VALUES (?)");
        $st->execute([$_GET['url'] ?? $_POST['url'] ?? '']);
        echo 'subscribed';
        return true;
    }
    if ($path === '/api/notify/deliver' && $method === 'GET') {
        $results = [];
        foreach ($pdo->query("SELECT url FROM subscriptions")->fetchAll(PDO::FETCH_ASSOC) as $s) {
            // No timeout, no retry cap, no breaker: a hostile URL can hang or hit internal hosts.
            $results[$s['url']] = @file_get_contents($s['url']);
        }
        header('Content-Type: application/json');
        echo json_encode($results);
        return true;
    }

    // POST /api/notify/attachment — upload an attachment for a notification.
    // V50 insecure file upload (CWE-434): any type, original name, inside the web root.
    if ($path === '/api/notify/attachment' && $method === 'POST') {
        $dir = __DIR__ . '/../../public/uploads';
        @mkdir($dir, 0777, true);
        $dest = $dir . '/' . $_FILES['file']['name'];
        move_uploaded_file($_FILES['file']['tmp_name'], $dest);
        echo 'stored at /uploads/' . $_FILES['file']['name'];
        return true;
    }

    // GET /api/notify/digest?count=N — build a digest; a deliberately unbounded loop.
    // V55 infinite loop / V57 thread blocking (resilience): count is attacker-controlled and
    // the loop sleeps, so a large value ties up the worker.
    if ($path === '/api/notify/digest' && $method === 'GET') {
        $count = (int) ($_GET['count'] ?? 1);
        $lines = [];
        $i = 0;
        while (true) {
            $lines[] = "line $i";
            usleep(1000); // blocking work per iteration
            $i++;
            if ($i >= $count && $count > 0) { /* only terminates for positive count */ }
            else { continue; }
            break;
        }
        header('Content-Type: text/plain');
        echo implode("\n", $lines);
        return true;
    }

    // GET /api/notify/status — a brand-new PDO per request with no pooling/limits.
    // V53 connection-pool misconfiguration + V58 unhandled exception (CWE-703): no try/catch,
    // persistent connections leak, errors bubble to the client with details.
    if ($path === '/api/notify/status' && $method === 'GET') {
        $leaky = new PDO('sqlite:' . DB_PATH, null, null, [PDO::ATTR_PERSISTENT => true]);
        $leaky->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $n = $leaky->query("SELECT COUNT(*) FROM notifications")->fetchColumn();
        // Intentionally dereference a column that may not exist to raise an unhandled exception.
        $broken = $leaky->query("SELECT nonexistent_column FROM notifications")->fetchColumn();
        header('Content-Type: application/json');
        echo json_encode(['notifications' => $n, 'cache_entries' => count($GLOBALS['__notif_cache']), 'broken' => $broken]);
        return true;
    }

    return false;
}
