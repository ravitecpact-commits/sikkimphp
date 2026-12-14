# V17 insecure Docker configuration (deliberate): unpinned base, root user, secrets baked in, world-writable web root
FROM php:8-apache
RUN apt-get update && apt-get install -y --no-install-recommends unzip iputils-ping libsqlite3-dev && docker-php-ext-install pdo_sqlite || true
COPY --from=composer:latest /usr/bin/composer /usr/bin/composer
WORKDIR /var/www
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-interaction --ignore-platform-reqs || true
COPY . /var/www
RUN sed -i 's#/var/www/html#/var/www/public#' /etc/apache2/sites-available/000-default.conf \
 && printf '<Directory /var/www/public>\nAllowOverride All\nFallbackResource /index.php\n</Directory>\n' >> /etc/apache2/apache2.conf \
 && chmod -R 777 /var/www
ENV DB_PASSWORD=Sikkim@2026
EXPOSE 80
