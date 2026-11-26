---
name: live-evidence
description: Get from "I think this is exploitable" to a packet that contains the actual bytes, using Burp MCP (or a browser/HTTP MCP) plus captured traffic. Covers wiring the MCP server into the harness, sending the two-arm pair, exporting the capture, ingesting it into a packet with real status codes and response hashes, and re-running the gate. Use when the agent can describe an exploit but has not sent it, when a packet has hand-typed requests, when you need a Collaborator/OOB callback recorded, or when a triager asked for the exact request/response.
triggers:
  - burp mcp
  - send request
  - capture traffic
  - har
  - repeater
  - collaborator
  - out of band
  - actual response
  - ingest evidence
platform: [web, api]
version: 0.1.0
license: Apache-2.0
---

# Live evidence

There is one failure this skill exists to prevent: a packet whose requests were
typed by a model instead of sent to the target. It reads fine, it validates on
shape, and it dies on the first triager replay. The fix is mechanical — send the
requests with a real HTTP client, capture what came back, and let the packet carry
the captured bytes.

## 1. Wire the hands

```bash
kestrel mcp list                                   # servers + which harnesses exist here
kestrel mcp init --server burp playwright          # writes the harness config, with backup
kestrel mcp init --server burp --harness codex --dry-run   # inspect before writing
```

Then `/reload` (or restart) the harness and confirm the tools appear as
`mcp__burp__*` / `mcp__playwright__*`.

Requirements, in the order they bite:

- **Burp MCP Server extension** enabled in Burp, listening on `127.0.0.1:9876`.
- Its **stdio proxy jar** for harnesses that do not speak streamable HTTP:
  `java -jar ~/.BurpSuite/mcp-proxy/mcp-proxy-all.jar --sse-url http://127.0.0.1:9876`.
  Pi speaks HTTP directly — use `--server burp-http` there.
- A browser (Playwright) only when the flow needs JavaScript, a login, or DOM
  sinks. SPA route discovery without a browser is guesswork.

## 2. Send the pair, not the payload

The pair is the whole point. `core/proof-discipline` requires two arms; this is
where you get them:

1. **Owner arm** — with the victim's/owner's own credential, on the owner's own
   object. This proves the endpoint works and shows the canonical response shape.
2. **Attacker arm** — same request, same object id, the attacker's credential.
3. **Control** — the cheapest probe that should *not* show the defect: the
   attacker's own object id (isolates "missing owner check" from "public
   endpoint"), or the same request with the token removed (isolates auth).

Send them in the same session, in that order, and keep the responses. If the
target issues a callback (SSRF, XXE, blind XSS), generate the Collaborator payload
first and record the interaction id — an OOB hit with a timestamp is the strongest
single piece of evidence in web testing.

## 3. Capture it as data

Three capture paths, in order of reliability:

```bash
# a) HAR export (Burp: Proxy > HTTP history > Export; also mitmproxy, Caido, Chrome)
kestrel packet ingest packets/cross-tenant-read.json \
  --har ~/caps/2026-01-01-session.har --role attacker \
  --match '/v1/invoices/9001'

# b) the curl you actually ran (response body in a file)
kestrel packet ingest packets/x.json --role owner \
  --curl "curl -s -H 'authorization: Bearer B' https://api.example.com/v1/invoices/9001" \
  --response-file /tmp/owner.json --status 200

# c) raw request pasted from Repeater (request line + headers + body)
kestrel packet ingest packets/x.json --role attacker \
  --raw /tmp/repeater-request.txt --response-file /tmp/repeater-response.txt --status 200
```

What ingest does, and refuses to do:

- records `method`, `url`, `status`, `response_excerpt`, `response_sha256`, the
  evidence-bearing request headers, and `captured_via` / `captured_at`;
- **strips** transport noise (`Host`, `content-length`, `sec-ch-*`, …) so the
  packet stays readable;
- **refuses** a capture whose response is missing, whose host is out of scope, or
  that is already in the packet under the same role;
- **re-seals** the packet, because editing a sealed packet is by definition
  tampering;
- does **not** set a verdict. Ingesting a two-arm pair does not make a finding;
  the control, the second run, and the scope assertion are still missing, and the
  gate will say so.

## 4. Re-run the gate, and read the failures as instructions

```bash
kestrel packet check packets/cross-tenant-read.json
```

Typical sequence after a first ingest:

```
[NO_CONTROL]      no negative control
[NOT_REPRODUCED]  reproduction.runs must be >= 2
[NO_SCOPE_ASSERTION] scope.asserted_at is empty
```

Each line names the next action, not a formatting problem. Run the attacker arm
again from a clean state (fresh login, fresh session) for `runs: 2`; run the
control; then:

```bash
kestrel scope assert api.example.com     # paste asserted_at into scope.asserted_at
kestrel packet seal packets/cross-tenant-read.json
kestrel packet check packets/cross-tenant-read.json
```

## 5. When the harness has no MCP

Fall back in this order, and record which one you used in `captured_via`:

1. `curl` through the shell, output to a file — enough for most REST bugs.
2. A saved raw request from Repeater, replayed with `curl --data-binary`.
3. The proxy's own export (HAR/XML) — parse it with `--har`, or convert to a raw
   request and use `--raw`.

What is *not* acceptable: typing the response from memory, or writing
`"status": 200` because you expected it. A packet built that way is the exact
thing this bundle exists to reject — and the hash field makes it visible to
anyone who asks for the capture.

## Pitfalls

- **Cached response.** A second run that hits a cache is not a second run. Use a
  fresh session or a cache-busting parameter that the app itself would send.
- **Proxy interception of your own test browser** hides `SameSite`/`Secure`
  cookie behaviour. Run the control in the same browser with the same settings.
- **Collaborator payload reuse.** One payload per test, or the interaction cannot
  be attributed. Record the interaction id in the packet's runtime evidence.
- **Truncated HAR bodies.** Some tools cap `content.text`; if the excerpt is
  shorter than the actual body, the hash will differ from a re-fetch. Say which
  one the hash covers.
- **Scope drift mid-session.** `ingest` checks scope per capture, so a redirect to
  a third-party host is dropped automatically. Do not "fix" that by widening the
  scope file.
