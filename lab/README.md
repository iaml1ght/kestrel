# Local trap lab (W0–W5 self-test)

Reproduces the whole loop against `kestrel bench` (10 endpoints: 7 that look
vulnerable and are not, 3 that are).

```bash
# 1. trap app
kestrel bench start --port 3002

# 2. scope + gatekeeper (loopback only, allow_private=true)
PYTHONPATH=reconflow python3 -m reconflow gatekeeper \
  --config lab/scope.toml --port 8090 --log lab/exchanges.jsonl &

# 3. W3/W4: probe through the proxy, write packets
python3 lab/hunt_bench.py http://127.0.0.1:8090

# 4. gates
for f in lab/packets/*.json; do kestrel packet check "$f"; done
for f in lab/packets/*.json; do PYTHONPATH=reconflow python3 -m reconflow verify-packet \
  --packet "$f" --exchanges lab/exchanges.jsonl; done

# 5. calibration
kestrel bench score --dir lab/packets
kestrel ledger reconcile --file lab/coverage.json --packets-dir lab/packets
```

Expected: `precision 100%`, `recall 100%`, `no false positives`,
`ledger and packets agree`.

Every packet's `http_exchange_id` and `response_sha256` come from
`lab/exchanges.jsonl`, so a hand-edited excerpt fails `verify-packet` instead of
sneaking into the report.
