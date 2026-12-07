<?php
$data = $_COOKIE['prefs'];                            // EXPECT deserialization
$prefs = unserialize($data);
