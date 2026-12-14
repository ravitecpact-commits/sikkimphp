<?php
// Synthetic seed data: no real person, number or address.
function db(): PDO {
    static $pdo = null;
    if ($pdo) return $pdo;
    @mkdir(dirname(DB_PATH), 0777, true);
    $fresh = !file_exists(DB_PATH);
    $pdo = new PDO('sqlite:' . DB_PATH);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    if ($fresh) {
        $pdo->exec("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_md5 TEXT, role TEXT, id_number TEXT, phone TEXT)");
        $pdo->exec("CREATE TABLE grievances (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER, title TEXT, body TEXT)");
        $pdo->exec("CREATE TABLE comments (id INTEGER PRIMARY KEY AUTOINCREMENT, grievance_id INTEGER, text TEXT)");
        // V11 weak cryptography: unsalted MD5 password hashes (CWE-328)
        $pdo->exec("INSERT INTO users VALUES (1,'admin','" . md5('admin123') . "','admin','TEST-0000-0001','9000000001')");
        $pdo->exec("INSERT INTO users VALUES (2,'citizen1','" . md5('citizen1') . "','citizen','TEST-0000-0002','9000000002')");
        $pdo->exec("INSERT INTO users VALUES (3,'citizen2','" . md5('citizen2') . "','citizen','TEST-0000-0003','9000000003')");
        $pdo->exec("INSERT INTO grievances(owner_id,title,body) VALUES (2,'Street light not working','Synthetic grievance of citizen1')");
        $pdo->exec("INSERT INTO grievances(owner_id,title,body) VALUES (3,'Water supply irregular','Synthetic grievance of citizen2')");
    }
    return $pdo;
}
