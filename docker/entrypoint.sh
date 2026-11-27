#!/bin/sh
set -eu

if [ -z "${P_NAME:-}" ] || [ -z "${P_BIN:-}" ]; then
    echo "Error: P_NAME or P_BIN not set" >&2
    exit 1
fi

cd "/${P_NAME}/" || { echo "Failed to cd to /${P_NAME}/" >&2; exit 1; }

# Verify mounted config/storage directories are writable by the non-root container user (UID/GID 1000).
for dir in "/${P_NAME}/config" "/${P_NAME}/storage"; do
    if [ -d "$dir" ] && [ ! -w "$dir" ]; then
        echo "Error: mounted directory '$dir' is not writable by uid=$(id -u) gid=$(id -g)." >&2
        echo "Hint: on the host, ensure ownership matches the non-root container user: chown -R 1000:1000 <host_dir>" >&2
        exit 1
    fi
done

# Exec directly so SIGTERM reaches the Go server for graceful shutdown
# and logs flow cleanly to container stdout/stderr without unbounded c.log files.
exec "/${P_NAME}/${P_BIN}" run "$@"
