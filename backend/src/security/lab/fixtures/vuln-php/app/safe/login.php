<?php require __DIR__."/../db.php";
// FIXED: parameterised query.
$u = $_POST['username'] ?? $_GET['username'] ?? '';
$p = $_POST['password'] ?? $_GET['password'] ?? '';
$pdo = db();
$stmt = $pdo->prepare("SELECT id,username,role FROM users WHERE username = ? AND password = ?");
$stmt->execute([$u, $p]);
$row = $stmt->fetch(PDO::FETCH_ASSOC);
header('Content-Type: application/json');
if ($row) echo json_encode(["ok"=>true,"user"=>$row]);
else { http_response_code(401); echo json_encode(["ok"=>false]); }
