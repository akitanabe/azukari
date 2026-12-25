FROM mcr.microsoft.com/devcontainers/php:8.5-trixie

RUN apt-get update \
    && apt-get install -y --no-install-recommends elan libonig-dev libpq-dev zstd \
    && docker-php-ext-install mbstring pdo_mysql pdo_pgsql \
    && rm -rf /var/lib/apt/lists/*

# The base image loads Xdebug. Enable coverage only when requested by Composer.
RUN echo 'xdebug.mode=off' > "$PHP_INI_DIR/conf.d/zz-azukari-xdebug.ini" \
    && XDEBUG_MODE=coverage php -r 'exit(in_array("coverage", xdebug_info("mode"), true) ? 0 : 1);'
