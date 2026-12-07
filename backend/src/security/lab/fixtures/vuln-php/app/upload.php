<?php
// VULN: CWE-434 unrestricted file upload — no type/extension validation, stored in webroot.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['f'])) {
  $dir = __DIR__ . "/uploads/";
  @mkdir($dir, 0777, true);
  $dest = $dir . basename($_FILES['f']['name']);
  move_uploaded_file($_FILES['f']['tmp_name'], $dest);
  echo "stored:/uploads/" . basename($_FILES['f']['name']);
} else {
  echo '<form method=post enctype=multipart/form-data><input type=file name=f><button>up</button></form>';
}
