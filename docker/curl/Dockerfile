# Build a reference client with ngtcp2 HTTP/3; the standard curl image lacks it.
FROM alpine:3.23
RUN apk add --no-cache build-base curl gnutls-dev nghttp2-dev nghttp3-dev ngtcp2-dev pkgconf \
    && curl -fsSL https://curl.se/download/curl-8.23.0.tar.xz -o /tmp/curl.tar.xz \
    && echo '8dadd7d2536a314f982ad05a651b713f426bf7d02cc2c76cffb9796f2218e6c5  /tmp/curl.tar.xz' | sha256sum -c - \
    && tar -xJf /tmp/curl.tar.xz -C /tmp \
    && cd /tmp/curl-8.23.0 \
    && ./configure --with-gnutls --with-nghttp2 --with-nghttp3 --with-ngtcp2 \
         --without-libpsl --disable-manual \
    && make -j2 \
    && make install \
    && rm -rf /tmp/curl-8.23.0 /tmp/curl.tar.xz
ENTRYPOINT ["/usr/local/bin/curl"]
