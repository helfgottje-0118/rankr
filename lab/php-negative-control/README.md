# PHP 8 negative control

This fixture checks the secure runtime behavior relevant to CVE-2007-3205. It checks the native function signature and parses a harmless constant into an explicit result array. It uses no historical vulnerable software, no HTTP requests, and no application-specific data. Its output describes the fixture runtime only.

## Run after local operator approval

Use Docker Engine with Compose V2. Review the Dockerfile and Compose configuration, then run from this directory.

```sh
docker pull php:8.5.13-cli
docker compose build
docker compose run --rm --no-deps php-negative-control
```

Image acquisition occurs before validation. The validation container has no network, published ports, bind mounts, elevated capabilities, or writable root filesystem. It runs under an unprivileged UID with process, CPU, and memory limits. Capture stdout as the run record. A pass reports the observed PHP version and output behavior. If a run hangs, interrupt it and run `docker compose down --remove-orphans`. That command also removes leftover Compose resources. The base and built images remain cached.

The CLI test can also be run directly with `php negative-control.php`. That mode tests the host PHP version and does not validate Docker isolation.
