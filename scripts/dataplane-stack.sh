# Data-plane Docker stack: builds and runs acd + wtp + sta as three separate
# containers sharing the host network, then reports the STA result.
#
# Usage:
#   scripts/dataplane-stack.sh [--count N] [--timeout-ms T] [--compose]
#
# Defaults to `docker compose up` (build).
# Exits 0 if the STA bridge test passes, non-zero otherwise.
set -e

cd "$(dirname "$0")/.."

COUNT=1
TIMEOUT_MS=6000
while [ $# -gt 0 ]; do
    case "$1" in
        --count) COUNT="$2"; shift 2 ;;
        --timeout-ms) TIMEOUT_MS="$2"; shift 2 ;;
        --compose) shift ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
done

echo "==> building binaries (make all)"
make all

echo "==> building + running stack via compose (count=$COUNT)"
STA_COUNT="$COUNT" STA_TIMEOUT_MS="$TIMEOUT_MS" \
    docker compose -f docker/compose.yml up --build --abort-on-container-exit \
    > /tmp/opencode/stack-compose.log 2>&1

echo "==> stack exited; logs below (see also /tmp/opencode/stack-compose.log)"
docker compose -f docker/compose.yml logs --no-color | sed -n '/sta: /,$p' || true

docker compose -f docker/compose.yml down -v --remove-orphans >/dev/null 2>&1 || true