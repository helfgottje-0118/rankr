<?php
$name = $_GET['name'];                                // EXPECT xss
echo "<h1>Hello $name</h1>";
