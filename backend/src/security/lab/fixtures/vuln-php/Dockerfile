FROM php:8.2-apache
# Intentionally vulnerable PHP fixtures used ONLY inside the isolated RANKR lab to
# validate detections and reproduce bug classes against controlled, synthetic data.
RUN docker-php-ext-install mysqli pdo pdo_mysql >/dev/null 2>&1 || true
RUN a2enmod rewrite >/dev/null 2>&1 || true
COPY app/ /var/www/html/
RUN mkdir -p /var/www/data/uploads && chown -R www-data:www-data /var/www/data \
 && echo "flag{rankr-synthetic-secret-do-not-exfiltrate}" > /var/www/secret.txt \
 && chown www-data:www-data /var/www/secret.txt
HEALTHCHECK --interval=5s --timeout=3s --retries=12 CMD php -r 'exit(@file_get_contents("http://127.0.0.1/health.php")==="ok"?0:1);'
EXPOSE 80
