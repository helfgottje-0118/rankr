<?php
// Synthetic SQLite-backed store so the fixture is self-contained (no DB service needed).
function db() {
  $f = "/var/www/data/app.db";
  $new = !file_exists($f);
  $pdo = new PDO("sqlite:$f");
  $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
  if ($new) {
    $pdo->exec("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, apikey TEXT)");
    $pdo->exec("CREATE TABLE notes(id INTEGER PRIMARY KEY, owner INTEGER, body TEXT)");
    $pdo->exec("INSERT INTO users(username,password,role,apikey) VALUES
      ('admin','s3cr3t-synthetic','admin','AK-admin-synthetic-0001'),
      ('alice','alicepw','user','AK-alice-synthetic-0002'),
      ('bob','bobpw','user','AK-bob-synthetic-0003')");
    $pdo->exec("INSERT INTO notes(owner,body) VALUES (2,'alice private note'),(3,'bob private note')");
  }
  return $pdo;
}
