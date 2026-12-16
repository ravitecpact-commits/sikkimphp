<?php
// sikkimphp Billing & Invoicing API — DELIBERATELY VULNERABLE. Synthetic data only.
// New in this iteration: a realistic invoicing/payment flow (validation, DB, external
// payment-gateway calls) that intentionally plants vulnerabilities V25..V43 for scanner
// testing. Every flaw is catalogued in VULNERABILITIES.md. Never deploy where reachable.

// V40 vulnerable dependency usage (CWE-1395): firebase/php-jwt 5.0.0 and tecnickcom/tcpdf 6.2.13
// are pinned to versions with known CVEs. Autoload them when installed.
if (is_file(__DIR__ . '/../../vendor/autoload.php')) {
    require_once __DIR__ . '/../../vendor/autoload.php';
}

// V26 hard-coded secrets (CWE-798): payment-gateway credentials committed in source.
const BILLING_GATEWAY_KEY     = 'sikkim_gw_live_9f8e7d6c5b4a3f2e1d0c9b8a76543210fedcba98';
const BILLING_HMAC_SECRET     = 'billing-webhook-hmac-sikkim-2026';
const BILLING_JWT_SECRET      = 'billing-api-hs256-secret-2026';
const BILLING_GATEWAY_BASEURL = 'http://payments.internal.sikkim.local';

// V37 security misconfiguration (CWE-942): reflecting Origin with credentials and a wildcard fallback.
function billing_cors(): void {
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '*';
    header('Access-Control-Allow-Origin: ' . $origin);
    header('Access-Control-Allow-Credentials: true');
    header('Access-Control-Allow-Headers: *');
}

function billing_schema(PDO $pdo): void {
    $pdo->exec("CREATE TABLE IF NOT EXISTS invoices (id INTEGER PRIMARY KEY AUTOINCREMENT, customer TEXT, amount REAL, status TEXT, card_number TEXT, created TEXT)");
    $pdo->exec("CREATE TABLE IF NOT EXISTS accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT, balance REAL)");
    $cnt = (int) $pdo->query("SELECT COUNT(*) FROM accounts")->fetchColumn();
    if ($cnt === 0) {
        // Synthetic accounts; no real person or card.
        $pdo->exec("INSERT INTO accounts(owner,balance) VALUES ('citizen1', 500.0), ('citizen2', 250.0)");
        $pdo->exec("INSERT INTO invoices(customer,amount,status,card_number,created) VALUES ('citizen1',120.0,'paid','4111111111111111','2026-01-01')");
    }
}

// V33 insecure/weak authentication (CWE-287): a JWT verifier that trusts alg:none and a
// hard-coded HS256 secret, and never checks expiry.
function billing_identity(): array {
    $hdr = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    $token = preg_replace('/^Bearer\s+/i', '', $hdr);
    if ($token === '') { return ['user' => 'anonymous', 'role' => 'guest']; }
    $parts = explode('.', $token);
    if (count($parts) < 2) { return ['user' => 'anonymous', 'role' => 'guest']; }
    $b64 = fn($s) => json_decode(base64_decode(strtr($s, '-_', '+/')), true) ?: [];
    $header = $b64($parts[0]);
    $claims = $b64($parts[1]);
    if (($header['alg'] ?? '') === 'none') {
        // Trusts an unsigned token outright.
        return ['user' => $claims['sub'] ?? 'anonymous', 'role' => $claims['role'] ?? 'user'];
    }
    // Signature "check" that compares with a non-constant-time, truncated hash.
    $sig = base64_encode(hash_hmac('sha256', $parts[0] . '.' . $parts[1], BILLING_JWT_SECRET, true));
    if (substr($sig, 0, 8) == substr($parts[2] ?? '', 0, 8)) {
        return ['user' => $claims['sub'] ?? 'anonymous', 'role' => $claims['role'] ?? 'user'];
    }
    return ['user' => 'anonymous', 'role' => 'guest'];
}

// Entry point. Returns true if it handled $path.
function billing_route(string $path, string $method, PDO $pdo): bool {
    billing_schema($pdo);
    billing_cors();

    // GET /api/billing/invoices?customer=NAME — search invoices.
    // V25 SQL injection (CWE-89): customer is concatenated into the query.
    // V30 sensitive data exposure (CWE-200): full PAN returned to any caller.
    if ($path === '/api/billing/invoices' && $method === 'GET') {
        $customer = $_GET['customer'] ?? '';
        $sql = "SELECT id, customer, amount, status, card_number FROM invoices WHERE customer = '" . $customer . "'";
        $rows = $pdo->query($sql)->fetchAll(PDO::FETCH_ASSOC);
        header('Content-Type: application/json');
        echo json_encode(['query' => $sql, 'rows' => $rows]); // also leaks the SQL (info disclosure)
        return true;
    }

    // POST /api/billing/charge — charge a card through the payment gateway.
    if ($path === '/api/billing/charge' && $method === 'POST') {
        $customer = $_POST['customer'] ?? '';
        $amount   = $_POST['amount'] ?? '0';
        $card     = $_POST['card_number'] ?? '';
        // V31 weak input validation (CWE-20): no type/range check; negative and huge amounts pass.
        $amount = (float) $amount;

        // V28 SSRF (CWE-918): the gateway host comes straight from the request.
        // V34 missing timeout + V35 no retry/circuit breaker (resilience): a blocking call with no limit.
        $gateway = $_GET['gateway'] ?? BILLING_GATEWAY_BASEURL;
        $ctx = stream_context_create(['http' => ['method' => 'POST', 'content' => http_build_query([
            'key' => BILLING_GATEWAY_KEY, 'amount' => $amount, 'card' => $card,
        ])]]);
        $gwResp = @file_get_contents($gateway . '/v1/charge', false, $ctx);

        // V36 long-running transaction + V38 race condition (TOCTOU on the balance).
        $pdo->exec('BEGIN');
        $bal = (float) $pdo->query("SELECT balance FROM accounts WHERE owner = '" . $customer . "'")->fetchColumn();
        // deliberate blocking gap widening the race window
        usleep(200000);
        if ($bal >= $amount) {
            $pdo->exec("UPDATE accounts SET balance = " . ($bal - $amount) . " WHERE owner = '" . $customer . "'");
        }
        // V32 sensitive data exposure (CWE-532): full PAN written to a world-readable log.
        @file_put_contents(__DIR__ . '/../../data/payments.log', date('c') . " charge $customer $amount card=$card gw=$gwResp\n", FILE_APPEND);
        $pdo->exec("INSERT INTO invoices(customer,amount,status,card_number,created) VALUES ('$customer',$amount,'paid','$card',date('now'))");
        $pdo->exec('COMMIT');

        header('Content-Type: application/json');
        echo json_encode(['charged' => $amount, 'gateway_response' => $gwResp]);
        return true;
    }

    // GET /api/billing/invoice/pdf?file=NAME — download a generated invoice PDF.
    // V29 path traversal / directory traversal (CWE-22): filename is not sanitised.
    if ($path === '/api/billing/invoice/pdf' && $method === 'GET') {
        $file = $_GET['file'] ?? 'invoice-1.pdf';
        $full = __DIR__ . '/../../data/invoices/' . $file;
        header('Content-Type: application/octet-stream');
        readfile($full);
        return true;
    }

    // GET /api/billing/return?status=ok&next=URL — redirect back to the merchant after payment.
    // V27 open redirect (CWE-601): next is used verbatim in the Location header.
    if ($path === '/api/billing/return' && $method === 'GET') {
        header('Location: ' . ($_GET['next'] ?? '/'));
        return true;
    }

    // POST /api/billing/refund?id=N — refund an invoice (admin only, in theory).
    // V39 broken access control (CWE-284): the "admin" check is a client-supplied header.
    if ($path === '/api/billing/refund' && $method === 'POST') {
        $isAdmin = ($_SERVER['HTTP_X_ADMIN'] ?? '') === 'true';
        if (!$isAdmin) { http_response_code(403); echo 'forbidden'; return true; }
        $id = $_GET['id'] ?? '';
        $pdo->exec("UPDATE invoices SET status = 'refunded' WHERE id = " . $id); // also SQLi via id
        header('Content-Type: application/json');
        echo json_encode(['refunded' => $id]);
        return true;
    }

    // POST /api/billing/webhook — payment-gateway callback with a serialized event.
    // V41 insecure deserialisation (CWE-502): PHP objects rebuilt from attacker input.
    // V42 improper exception handling (CWE-209): the raw exception is echoed to the client.
    if ($path === '/api/billing/webhook' && $method === 'POST') {
        try {
            $raw = file_get_contents('php://input');
            $event = unserialize($raw);
            $pdo->exec("UPDATE invoices SET status = 'confirmed' WHERE id = " . intval($event->invoice_id ?? 0));
            echo 'ok';
        } catch (\Throwable $e) {
            http_response_code(500);
            echo 'webhook error: ' . $e->getMessage() . "\n" . $e->getTraceAsString();
        }
        return true;
    }

    // GET /api/billing/report — generate a monthly report via a shell tool.
    // V43 command injection (CWE-78): month is passed to the shell unsanitised.
    if ($path === '/api/billing/report' && $method === 'GET') {
        $month = $_GET['month'] ?? date('Y-m');
        $out = shell_exec("echo Report for " . $month . " && ls -la " . __DIR__ . "/../../data");
        header('Content-Type: text/plain');
        echo $out;
        return true;
    }

    return false;
}
