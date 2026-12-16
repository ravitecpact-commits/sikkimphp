<?php
// sikkimphp: a DELIBERATELY VULNERABLE grievance portal used to measure CyberShield Sikkim's scanners.
// Every flaw is listed in VULNERABILITIES.md. Synthetic data only. Never deploy where people can reach it.
require __DIR__ . '/../config/config.php';
require __DIR__ . '/../src/db.php';
require __DIR__ . '/../src/api/billing.php';
require __DIR__ . '/../src/api/notifications.php';

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$method = $_SERVER['REQUEST_METHOD'];

// New Billing & Notification APIs (deliberately vulnerable; see VULNERABILITIES.md V25..V58).
if (strpos($path, '/api/billing') === 0 && billing_route($path, $method, db())) { exit; }
if (strpos($path, '/api/notify') === 0 && notif_route($path, $method, db())) { exit; }
// V15 missing security headers: no CSP, HSTS, X-Frame-Options or X-Content-Type-Options; version disclosed
header('X-Powered-By: PHP/' . PHP_VERSION);

function json($data) { header('Content-Type: application/json'); echo json_encode($data); exit; }

if ($path === '/' ) {
    echo '<h1>Sikkim grievance portal: deliberately vulnerable test application (PHP)</h1><p>Synthetic data. For CyberShield scanner testing only.</p>'
       . '<form action="/search"><input name="q"><button>Search</button></form><form action="/hello"><input name="name"><button>Greet</button></form>'
       . '<a href="/redirect?next=/">Home</a> <a href="/api/grievance?id=1">Grievance 1</a> <a href="/grievances">All grievances</a>'
       . '<hr><h2>APIs</h2>'
       . '<a href="/api/billing/invoices?customer=citizen1">Billing: invoices</a> '
       . '<a href="/api/notify">Notifications</a> '
       . '<a href="/api/notify/preview?msg=hello">Notify preview</a>';
    exit;
}

// V1 SQL injection (CWE-89): the search term is concatenated into the query
if ($path === '/search') {
    $rows = db()->query("SELECT id, title FROM grievances WHERE title LIKE '%" . $_GET['q'] . "%'")->fetchAll(PDO::FETCH_ASSOC);
    json($rows);
}

// V2 reflected XSS (CWE-79)
if ($path === '/hello') {
    echo "<h1>Welcome, " . ($_GET['name'] ?? 'citizen') . "</h1>";
    exit;
}

// V3 stored XSS (CWE-79): comments stored and echoed raw
if ($path === '/comments' && $method === 'POST') {
    $st = db()->prepare("INSERT INTO comments(grievance_id, text) VALUES (?, ?)");
    $st->execute([$_POST['grievance_id'], $_POST['text']]);
    echo 'saved';
    exit;
}
if ($path === '/comments') {
    $st = db()->prepare("SELECT text FROM comments WHERE grievance_id = ?");
    $st->execute([$_GET['grievance_id'] ?? 1]);
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $c) { echo "<li>" . $c['text'] . "</li>"; }
    exit;
}

// V24 stored XSS, second sink (CWE-79): grievance titles rendered raw
if ($path === '/grievances' && $method === 'POST') {
    $st = db()->prepare("INSERT INTO grievances(owner_id, title, body) VALUES (?, ?, '')");
    $st->execute([$_POST['owner_id'] ?? 2, $_POST['title']]);
    echo 'filed';
    exit;
}
if ($path === '/grievances') {
    foreach (db()->query("SELECT title FROM grievances")->fetchAll(PDO::FETCH_ASSOC) as $g) { echo "<li>" . $g['title'] . "</li>"; }
    exit;
}

// V4 SSRF (CWE-918): fetches any URL, including internal addresses and file://
if ($path === '/fetch') {
    echo file_get_contents($_GET['url']);
    exit;
}

// V5 IDOR (CWE-639): any grievance by id, no ownership check
if ($path === '/api/grievance') {
    json(db()->query("SELECT * FROM grievances WHERE id = " . intval($_GET['id']))->fetch(PDO::FETCH_ASSOC));
}

// V21 missing authorisation (CWE-862): anyone can delete
if ($path === '/api/grievance/delete') {
    db()->exec("DELETE FROM grievances WHERE id = " . intval($_GET['id']));
    json(['deleted' => true]);
}

// V6 command injection (CWE-78)
if ($path === '/ping') {
    echo '<pre>' . shell_exec('ping -c 1 ' . $_GET['host']) . '</pre>';
    exit;
}

// V7 path traversal (CWE-22)
if ($path === '/download') {
    readfile(__DIR__ . '/uploads/' . $_GET['file']);
    exit;
}

// V18 unrestricted file upload (CWE-434): any type, original name, into the web root
if ($path === '/upload' && $method === 'POST') {
    @mkdir(__DIR__ . '/uploads', 0777, true);
    move_uploaded_file($_FILES['file']['tmp_name'], __DIR__ . '/uploads/' . $_FILES['file']['name']);
    echo 'uploaded to /uploads/' . $_FILES['file']['name'];
    exit;
}

// V8 insecure deserialisation (CWE-502)
if ($path === '/import' && $method === 'POST') {
    $profile = unserialize(base64_decode(file_get_contents('php://input')));
    echo 'imported ' . print_r($profile, true);
    exit;
}

// V9 XXE (CWE-611): external entities substituted
if ($path === '/xml' && $method === 'POST') {
    $doc = new DOMDocument();
    $doc->loadXML(file_get_contents('php://input'), LIBXML_NOENT | LIBXML_DTDLOAD);
    echo $doc->textContent;
    exit;
}

// V19 open redirect (CWE-601)
if ($path === '/redirect') {
    header('Location: ' . $_GET['next']);
    exit;
}

// V12 sensitive data exposure (CWE-200): hashes and ID numbers in a public API
if ($path === '/api/users') {
    json(db()->query("SELECT * FROM users")->fetchAll(PDO::FETCH_ASSOC));
}

// V13 broken authentication (CWE-307): no lockout, MD5, predictable session token
if ($path === '/login' && $method === 'POST') {
    $st = db()->prepare("SELECT * FROM users WHERE username = ? AND password_md5 = ?");
    $st->execute([$_POST['username'], md5($_POST['password'])]);
    if ($st->fetch()) {
        mt_srand(time());
        json(['token' => dechex(mt_rand())]);
    }
    json(['error' => 'invalid']);
}

// V20 authentication bypass (CWE-287): loose comparison lets an empty array through
// V14 broken access control (CWE-284): the role comes from a cookie the client controls
if ($path === '/admin/users') {
    $ok = (isset($_GET['pass']) && strcmp($_GET['pass'], ADMIN_PASSWORD) == 0) || (($_COOKIE['role'] ?? '') === 'admin');
    if (!$ok) { http_response_code(403); echo 'forbidden'; exit; }
    json(db()->query("SELECT * FROM users")->fetchAll(PDO::FETCH_ASSOC));
}

// V22 security misconfiguration: phpinfo() reachable
if ($path === '/info') {
    phpinfo();
    exit;
}

http_response_code(404);
echo 'not found';
