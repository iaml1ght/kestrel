# Minimal bounded runner: python + curl, no package managers beyond apt.
# The agent code itself is mounted read-only from clonegit at runtime so the
# image never drifts from the pinned commit in MANIFEST.json.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates jq \
 && rm -rf /var/lib/apt/lists/*

COPY agent/entrypoint.sh /usr/local/bin/bounded-run
RUN chmod +x /usr/local/bin/bounded-run

WORKDIR /work
ENTRYPOINT ["/usr/local/bin/bounded-run"]
CMD ["sleep", "infinity"]
