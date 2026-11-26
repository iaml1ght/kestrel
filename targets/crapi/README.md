# crapi — BOLA lab

Local OWASP crAPI stack. Target classes: BOLA, BOLA-2, IDOR.

The app is broken in one known way on this image: `POST /identity/api/v2/vehicle/add_vehicle`
returns `403 "already added"` for any VIN because `VehicleOwnershipServiceImpl` hits a
`ClassCastException` (httpclient4 vs httpclient5). Use the seed users' existing vehicles, or
attach one with SQL. `identity` exposes it in its log, so do not chase it as a finding.

## Run

```bash
# stack (from /tmp/crAPI-main/deploy/docker)
docker compose -f docker-compose.yml --compatibility up -d

# gatekeeper + UI, two terminals
../../reconflow/bin/reconflow gatekeeper --config scope.toml --port 8081 --log exchanges.jsonl
../../reconflow/bin/reconflow ui --config scope.toml --target http://127.0.0.1:8888 \
  --proxy http://127.0.0.1:8081 --exchanges exchanges.jsonl --packets packets \
  --ledger coverage.json --kestrel-bin ../../kestrel-skills/bin/kestrel --port 8090
# open http://127.0.0.1:8090
```

Two accounts, one victim object, then: login both → pick the vehicle (fills the template) →
**chạy tam giác**.

Other endpoints: type the path with `{ID}` in it (e.g.
`/community/api/v2/community/posts/{ID}`), paste the victim id, keep the control shape
`cùng dạng`. Confirmed this way: cross-user community post read (`packets/ui-65f9fec8.json`) and
cross-user shop order read — testB gets adam007's order with phone number
(`/workshop/api/shop/orders/{ID}`, control `int` → 500, `packets/ui-f99b8ed5.json`).

Note the control rules: `200` + rỗng or `200` + body y hệt resource = control lỏng (INCONCLUSIVE);
`200` + body khác = qua nhưng có cảnh báo.
`CONFIRMED` unlocks the gates; the packet only passes if all four exchanges are logged and
the excerpt is byte-exact.

## Accounts in use

| role | email | note |
|---|---|---|
| owner | testB@gmail.com | id 12, owns `76f4032d-…` |
| attacker | hoanggiabaole2007@gmail.com | id 11, owns `7a00edfa-…` |

Signup verification codes: MailHog at http://127.0.0.1:8025.

## Attach a vehicle by hand

```bash
docker exec postgresdb psql -U admin -d crapi -t -c \
  "insert into vehicle_location (id,latitude,longitude) select coalesce(max(id),0)+1,'13.7','100.5' from vehicle_location;"
docker exec postgresdb psql -U admin -d crapi -t -c \
  "update vehicle_details set owner_id=<user_id>, location_id=(select max(id) from vehicle_location) where id=<vehicle_id>;"
```

![triangle](ui-proof.png)

## Notes

- `exchanges-loop-noise.jsonl` is a 19 MB artefact: before the self-target fix, opening the
  proxy address *as a website* made the gatekeeper forward to itself until the timeout.
- GUIDs are not guessable, so the real chain is: find a uuid leak (community post, mechanic
  report), then use it here. That is what `bridge` queues.
