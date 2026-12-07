<?php
$name = $_GET['name'];
echo "<h1>Hello " . htmlspecialchars($name) . "</h1>";          // escaped
