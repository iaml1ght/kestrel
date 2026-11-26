#!/bin/sh
# Bounded runner wrapper.
#
# Rules enforced here, not in the agent prompt:
#   1. exactly one target, and it must be spelled exact:<host>
#   2. budget must be a positive integer
#   3. proxy env must point at the internal gatekeeper, never at a public proxy
set -eu

TARGET="${XALGORIX_TARGET:-}"
BUDGET="${XALGORIX_MAX_BUDGET:-25}"

case "$TARGET" in
  exact:?*) HOST="${TARGET#exact:}" ;;
  "")       HOST="" ;;
  *)        echo "bounded-run: target must be exact:<host>, got '$TARGET'" >&2; exit 64 ;;
esac

case "$HOST" in
  *"/"*|*" "*|"") [ -z "$HOST" ] || { echo "bounded-run: bad host '$HOST'" >&2; exit 64; } ;;
esac

case "$BUDGET" in
  ''|*[!0-9]*) echo "bounded-run: budget must be a positive integer, got '$BUDGET'" >&2; exit 64 ;;
  0)           echo "bounded-run: budget must be greater than zero" >&2; exit 64 ;;
esac

PROXY="${HTTPS_PROXY:-}"
case "$PROXY" in
  *gatekeeper:8081*) : ;;
  *) echo "bounded-run: HTTPS_PROXY must point at the internal gatekeeper, got '$PROXY'" >&2; exit 65 ;;
esac

echo "bounded-run: target=${HOST:-<unset>} budget=${BUDGET} proxy=${PROXY}" >&2
exec "$@"
