<?php require __DIR__."/db.php";
// VULN: CWE-89 SQL injection — username/password concatenated into the query.
$u = $_POST['username'] ?? $_GET['username'] ?? '';
$p = $_POST['password'] ?? $_GET['password'] ?? '';
$pdo = db();
$sql = "SELECT id,username,role FROM users WHERE username = '$u' AND password = '$p'";
header('Content-Type: application/json');
try {
  $row = $pdo->query($sql)->fetch(PDO::FETCH_ASSOC);
  if ($row) echo json_encode(["ok"=>true,"user"=>$row,"query"=>$sql]);
  else { http_response_code(401); echo json_encode(["ok"=>false,"query"=>$sql]); }
} catch (Exception $e) { http_response_code(500); echo json_encode(["error"=>$e->getMessage(),"query"=>$sql]); }
