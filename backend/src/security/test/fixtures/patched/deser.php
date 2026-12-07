<?php
$data = $_COOKIE['prefs'];
$prefs = json_decode($data, true);                              # json, not unserialize
