<?php
$id = (int) $_GET['id'];                                        // cast
$wpdb->query($wpdb->prepare("SELECT * FROM t WHERE id = %d", $id));
echo esc_html($_GET['name']);                                   // escaped
$label = "password";                                            // a word, not a secret value
