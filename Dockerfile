FROM drogonframework/drogon:latest AS builder

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libsodium-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY CMakeLists.txt ./
COPY src ./src
COPY include ./include

RUN rm -rf /app/build \
    && cmake -S . -B /app/build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build /app/build -j

FROM drogonframework/drogon:latest AS runtime

WORKDIR /app

COPY --from=builder /usr/lib/x86_64-linux-gnu/libsodium.so* /usr/lib/x86_64-linux-gnu/
COPY --from=builder /usr/lib/x86_64-linux-gnu/libssl.so* /usr/lib/x86_64-linux-gnu/
COPY --from=builder /usr/lib/x86_64-linux-gnu/libcrypto.so* /usr/lib/x86_64-linux-gnu/

COPY --from=builder /app/build/auth_service /usr/local/bin/auth_service
COPY migrations ./migrations

ENV PORT=8080

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/auth_service"]
