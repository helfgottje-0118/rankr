<?php require __DIR__."/db.php";
// VULN: CWE-639 IDOR — returns any note by id with no ownership check.
$id = $_GET['id'] ?? 1;
$pdo = db();
$stmt = $pdo->query("SELECT * FROM notes WHERE id = " . intval($id));
header('Content-Type: application/json');
echo json_encode($stmt->fetch(PDO::FETCH_ASSOC));
