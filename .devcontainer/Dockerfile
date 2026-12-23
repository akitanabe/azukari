FROM mcr.microsoft.com/devcontainers/php:8.5-trixie

RUN apt-get update \
    && apt-get install -y --no-install-recommends libonig-dev libpq-dev \
    && docker-php-ext-install mbstring pdo_mysql pdo_pgsql \
    && rm -rf /var/lib/apt/lists/*
