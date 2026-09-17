# PHP image for the eeID signing demo.
# No Composer dependencies: the whole integration is a handful of server-side HTTP calls
# (curl, bundled with the official image) and one link the signer follows.
FROM php:8.3-cli

WORKDIR /app
COPY . /app

EXPOSE 8082

CMD ["php", "-S", "0.0.0.0:8082", "-t", "/app"]
