# Bounded sandbox

Full-auto runners (xalgorix, strix) get a network that has exactly one way out:
this gatekeeper. The boundary is enforced by Docker networking, not by prompt text.

```
hunt_egress (bridge)      hunt_int (internal: true)
        |                        |
   [gatekeeper] ----------- [xalgorix] [strix]
        |                       
   internet (only this container)
```

## Run

```bash
cd sandbox
cp state/scope.toml state/scope.toml.bak   # then edit include/exclude + authorized
docker compose up -d gatekeeper xalgorix
docker compose exec xalgorix curl -sS http://example.com -o /dev/null -w '%{http_code}\n'
```

## Verified behaviour (2026-11-25)

| Check | Command | Result |
|---|---|---|
| No direct DNS | `curl --noproxy '*' http://example.com` | `Could not resolve host` |
| No direct IP route | `curl --noproxy '*' http://93.184.215.14` | `Failed to connect` |
| In-scope through proxy | `curl http://example.com` (proxy env) | `200` |
| Out-of-scope through proxy | `curl https://api.github.com` | `451` |
| Target must be `exact:<host>` | `XALGORIX_TARGET=example.com` | exit 64 |
| Budget must be > 0 | `XALGORIX_MAX_BUDGET=0` | exit 64 |

Every forwarded exchange lands in `state/exchanges.jsonl` with `response_sha256`,
which is what `reconflow verify-packet` reads later.

## Env knobs

| Var | Default | Meaning |
|---|---|---|
| `XALGORIX_TARGET` | unset | must be `exact:<host>` |
| `XALGORIX_MAX_BUDGET` | 25 | hard stop for the runner |
| `XALGORIX_MAX_TOKENS` | 32000 | per-invocation token cap |
| `XALGORIX_BOUNDED_CONTEXT` | true | no cross-target context bleed |
| `CLONEGIT_DIR` | `../vendor/clonegit` | where the pinned repos live |
