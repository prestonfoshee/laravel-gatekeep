FROM node:22-bookworm-slim AS assets

WORKDIR /src

COPY demo/package.json demo/package-lock.json ./
RUN npm ci

COPY demo/ ./
RUN npm run build

FROM php:8.4-cli-bookworm

ENV COMPOSER_ALLOW_SUPERUSER=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        unzip \
        libicu-dev \
        libonig-dev \
        libpq-dev \
        libzip-dev \
    && docker-php-ext-install -j"$(nproc)" intl mbstring pdo_pgsql zip \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

WORKDIR /opt/gatekeep

COPY . /opt/gatekeep
COPY --from=assets /src/public/build /opt/gatekeep/demo/public/build

RUN cp /opt/gatekeep/demo/certs/dev.crt /usr/local/share/ca-certificates/gatekeep-demo.crt \
    && update-ca-certificates \
    && chmod +x /opt/gatekeep/demo/docker/entrypoint.sh \
    && cd /opt/gatekeep/demo \
    && composer update --no-dev --no-interaction --prefer-dist --no-progress --no-scripts \
    && composer dump-autoload --optimize --no-dev --no-scripts

WORKDIR /opt/gatekeep/demo

EXPOSE 8000

ENTRYPOINT ["/opt/gatekeep/demo/docker/entrypoint.sh"]
