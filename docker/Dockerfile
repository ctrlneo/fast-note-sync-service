FROM alpine:3.21

ARG TARGETOS
ARG TARGETARCH
ARG VERSION
ARG BUILD_DATE
ARG GIT_COMMIT

LABEL name="fast-note-sync-service"
LABEL version=${VERSION}
LABEL description="Fast Note Sync Service for Obsidian synchronization, WebGUI, and REST/MCP API."
LABEL maintainer="HaierKeys <haierkeys@gmail.com>"

LABEL org.opencontainers.image.title="Fast Note Sync Service"
LABEL org.opencontainers.image.created=${BUILD_DATE}
LABEL org.opencontainers.image.authors="HaierKeys <haierkeys@gmail.com>"
LABEL org.opencontainers.image.version=${VERSION}
LABEL org.opencontainers.image.description="Fast Note Sync Service for Obsidian synchronization, WebGUI, and REST/MCP API."
LABEL org.opencontainers.image.url="https://github.com/haierkeys/fast-note-sync-service"
LABEL org.opencontainers.image.source="https://github.com/haierkeys/fast-note-sync-service"
LABEL org.opencontainers.image.documentation="https://raw.githubusercontent.com/haierkeys/fast-note-sync-service/refs/heads/main/README.md"
LABEL org.opencontainers.image.revision=${GIT_COMMIT}
LABEL org.opencontainers.image.licenses="Apache-2.0"
LABEL org.opencontainers.image.vendor="HaierKeys"

ENV TZ=Asia/Shanghai
ENV P_NAME=fast-note-sync
ENV P_BIN=fast-note-sync-service

RUN apk upgrade --no-cache && \
    apk add --no-cache ca-certificates tzdata && \
    addgroup -g 1000 -S fns && \
    adduser -u 1000 -S -G fns -h /${P_NAME} -s /sbin/nologin fns && \
    mkdir -p /${P_NAME}/config /${P_NAME}/storage/logs /${P_NAME}/storage/database /${P_NAME}/storage/temp && \
    chown -R fns:fns /${P_NAME}

EXPOSE 9000
VOLUME /${P_NAME}/config
VOLUME /${P_NAME}/storage

COPY --chown=fns:fns ./build/${TARGETOS}_${TARGETARCH}/${P_BIN} /${P_NAME}/${P_BIN}
COPY --chown=fns:fns ./docker/entrypoint.sh /entrypoint.sh

RUN chmod 0755 /entrypoint.sh /${P_NAME}/${P_BIN}

USER fns
WORKDIR /${P_NAME}

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/fast-note-sync/fast-note-sync-service", "healthcheck"]

ENTRYPOINT ["/entrypoint.sh"]
