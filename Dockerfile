FROM rust:1.99-bookworm AS builder
RUN apt-get update && apt-get install -y cmake libclang-dev
WORKDIR /build
COPY . .
RUN cargo build --release --bin cf-solve

FROM rust:1.99-bookworm AS cfsolve-builder
RUN apt-get update && apt-get install -y cmake libclang-dev git
WORKDIR /cfsolve
RUN git clone --depth 1 https://github.com/Bharathboy1/cfsolve-fork.git . \
    && cargo build --release --bin cfsolve

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 ca-certificates libjemalloc2 libtcmalloc-minimal4t64 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/cf-solve /opt/pob/cf-solve
COPY --from=cfsolve-builder /cfsolve/target/release/cfsolve /opt/pob/cfsolve
COPY docker/pob-server.py /opt/pob/pob-server.py
COPY docker/cfsolve-wrapper.sh /opt/pob/cfsolve-wrapper.sh
COPY profiles/mac/ /opt/pob/profile/
RUN chmod +x /opt/pob/cf-solve /opt/pob/cfsolve /opt/pob/cfsolve-wrapper.sh
WORKDIR /opt/pob
ENV POB_BINARY=/opt/pob/cf-solve POB_MACHINE=/opt/pob/profile POB_PORT=9989 \
    POB_DEOBF_CMD=/opt/pob/cfsolve-wrapper.sh POB_DEOBF_ROUNDS=2 \
    POB_DEOBF_SKIP="dead properties,statements,control flow,state machines,int32 helpers,arrow blocks,dispatch,helper objects" \
    POB_COPY_PROP_MODE=linear_constants POB_MINIFY=1 \
    POB_TIMER_SCALE=1.0
EXPOSE 9989
CMD ["python3", "/opt/pob/pob-server.py"]
