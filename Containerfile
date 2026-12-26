FROM rust:1-bookworm AS builder
WORKDIR /src

RUN apt-get update && apt-get install -y --no-install-recommends \
      musl-tools \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add x86_64-unknown-linux-musl

COPY Cargo.toml Cargo.lock* ./
COPY crates/glance-config/Cargo.toml crates/glance-config/Cargo.toml
COPY crates/glance-policy/Cargo.toml crates/glance-policy/Cargo.toml
COPY crates/glance-auth/Cargo.toml crates/glance-auth/Cargo.toml
COPY crates/glance-notify/Cargo.toml crates/glance-notify/Cargo.toml
COPY crates/glance-store/Cargo.toml crates/glance-store/Cargo.toml
COPY crates/glance-db/Cargo.toml crates/glance-db/Cargo.toml
COPY crates/glance-api/Cargo.toml crates/glance-api/Cargo.toml
COPY crates/glance-cli/Cargo.toml crates/glance-cli/Cargo.toml

RUN mkdir -p \
      crates/glance-config/src \
      crates/glance-policy/src \
      crates/glance-auth/src \
      crates/glance-notify/src \
      crates/glance-store/src \
      crates/glance-db/src \
      crates/glance-api/src \
      crates/glance-cli/src \
    && echo "pub fn _d(){}" > crates/glance-config/src/lib.rs \
    && echo "pub fn _d(){}" > crates/glance-policy/src/lib.rs \
    && echo "pub fn _d(){}" > crates/glance-auth/src/lib.rs \
    && echo "pub fn _d(){}" > crates/glance-notify/src/lib.rs \
    && echo "pub fn _d(){}" > crates/glance-store/src/lib.rs \
    && echo "pub fn _d(){}" > crates/glance-db/src/lib.rs \
    && echo "pub fn _d(){}" > crates/glance-api/src/lib.rs \
    && echo "fn main(){}" > crates/glance-api/src/main.rs \
    && echo "pub fn _d(){}" > crates/glance-cli/src/lib.rs \
    && echo "fn main(){}" > crates/glance-cli/src/main.rs \
    && CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --workspace --target x86_64-unknown-linux-musl \
    && rm -rf crates/*/src

COPY crates crates
RUN touch crates/glance-config/src/lib.rs \
          crates/glance-policy/src/lib.rs \
          crates/glance-auth/src/lib.rs \
          crates/glance-notify/src/lib.rs \
          crates/glance-store/src/lib.rs \
          crates/glance-db/src/lib.rs \
          crates/glance-api/src/lib.rs \
          crates/glance-api/src/main.rs \
          crates/glance-cli/src/lib.rs \
          crates/glance-cli/src/main.rs \
    && CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --workspace --target x86_64-unknown-linux-musl

# Extract ONLY the `rbd` binary (Ceph 19 Squid) and its minimal musl shared libraries (no shell, no python, no apk)
FROM alpine:3.21 AS rbd-extractor
RUN apk add --no-cache ceph19-common ca-certificates \
    && mkdir -p /rootfs/usr/local/bin /rootfs/usr/bin /rootfs/lib /rootfs/usr/lib \
                /rootfs/etc/ssl/certs /rootfs/etc/glance/certs /rootfs/etc/ceph \
                /rootfs/var/lib/glance/staging /rootfs/var/lib/glance/tasks_work_dir \
                /rootfs/var/lib/glance/images /rootfs/var/log/kolla/glance /rootfs/tmp \
    && cp /usr/bin/rbd /rootfs/usr/bin/rbd \
    && for lib in $(ldd /usr/bin/rbd | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' | sort -u); do \
         cp -L --parents "$lib" /rootfs/; \
       done \
    && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt \
    && echo "glance:x:42415:42415:glance:/nonexistent:/sbin/nologin" > /rootfs/etc/passwd \
    && echo "glance:x:42415:" > /rootfs/etc/group \
    && chmod 1777 /rootfs/tmp \
    && chown -R 42415:42415 /rootfs/etc/glance /rootfs/var/lib/glance /rootfs/var/log/kolla/glance

FROM scratch AS runtime
COPY --from=rbd-extractor /rootfs /
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/glance-rs /usr/local/bin/glance-rs
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/glance-rs-manage /usr/local/bin/glance-rs-manage

USER 42415:42415
EXPOSE 9292
ENTRYPOINT ["/usr/local/bin/glance-rs"]
CMD ["--config", "/etc/glance/glance-api.conf"]
