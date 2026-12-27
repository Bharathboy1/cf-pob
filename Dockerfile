FROM rust:1.99-bookworm AS builder
RUN apt-get update && apt-get install -y cmake libclang-dev
WORKDIR /build
COPY . .
RUN cargo build --release --bin cf-solve

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 ca-certificates libjemalloc2 libtcmalloc-minimal4t64 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/cf-solve /opt/pob/cf-solve
COPY docker/pob-server.py /opt/pob/pob-server.py
COPY profiles/mac/ /opt/pob/profile/
RUN chmod +x /opt/pob/cf-solve
WORKDIR /opt/pob
ENV POB_BINARY=/opt/pob/cf-solve POB_MACHINE=/opt/pob/profile POB_PORT=9989
EXPOSE 9989
CMD ["python3", "/opt/pob/pob-server.py"]
