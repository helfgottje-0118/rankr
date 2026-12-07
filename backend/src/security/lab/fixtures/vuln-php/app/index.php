<?php
echo "<h1>RANKR synthetic vulnerable fixture</h1><ul>
<li>login.php (SQLi)</li><li>search.php?q= (XSS)</li><li>download.php?file= (path traversal)</li>
<li>ping.php?host= (command injection)</li><li>upload.php (unrestricted upload)</li><li>note.php?id= (IDOR)</li>
<li>safe/login.php (patched SQLi)</li></ul><p>Isolated lab only. Synthetic data.</p>";
