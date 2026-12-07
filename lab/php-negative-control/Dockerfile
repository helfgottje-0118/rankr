FROM php:8.5.13-cli
WORKDIR /lab
COPY --chmod=0444 negative-control.php .
USER 65534:65534
CMD ["php", "negative-control.php"]
