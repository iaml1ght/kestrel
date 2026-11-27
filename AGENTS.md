# AGENTS.md — kestrel-hunt

Toolchain săn bug có bằng chứng: scope gate → proxy ghi log → recon → tam giác 3 nhánh → packet → ledger.

## Luật cứng (không thoả hiệp)

1. Không có `scope.toml` với `authorized = true` thì không request ra mạng.
2. Mọi request đi qua gatekeeper proxy; request không có exchange id thì không phải bằng chứng.
3. Thiếu instrument (proxy chết, không browser, không listener OOB) ⇒ `INCONCLUSIVE`, không bao giờ `PASS`.
4. `PROVEN` chỉ sau khi `kestrel packet check` và `reconflow verify-packet` cùng PASS.
5. Excerpt trong packet lấy từ byte đã ghi trong `exchanges.jsonl`, không copy từ màn hình.
6. `scope.toml` là nguồn duy nhất; `kestrel-scope.json` / `caido-scope.json` / `burp-scope.json` /
   `gatekeeper-scope.json` là file sinh ra — không sửa tay.
7. Token/cookie phải bị che trước khi vào LLM hoặc report.
8. Không sửa `vendor/` (chỉ đọc tham khảo).

## Chạy

```bash
# test (bắt buộc xanh trước khi nói xong)
cd reconflow && python3 -m unittest discover -s tests      # 342 OK
cd kestrel-skills && .venv/bin/python -m pytest            # 54 passed  (python3 -m pytest KHÔNG có)

# engagement mẫu: targets/crapi
cd targets/crapi
../../reconflow/bin/reconflow gatekeeper --config scope.toml --port 8081 --log exchanges.jsonl
../../reconflow/bin/reconflow ui --config scope.toml --target http://127.0.0.1:8888 \
  --proxy http://127.0.0.1:8081 --exchanges exchanges.jsonl --packets packets \
  --ledger coverage.json --kestrel-bin ../../kestrel-skills/bin/kestrel --port 8090
```

Ports đang dùng: gatekeeper `8081`, UI `8090`, dashboard `8095`, hive `8787`, crAPI web `8888`, MailHog `8025`.

## Bản đồ

| Path | Là gì |
|---|---|
| `reconflow/reconflow/` | scope, gatekeeper, pipeline 8 stage, bridge, confirmers, xss, ui, waf, accounts, mailbox, authflow, oob, scope_tools, dashboard |
| `kestrel-skills/` | 151 skill + CLI `bin/kestrel` (packet/ledger/bench/route) |
| `lab/` | trap app + bench 10 packet để tự đo cổng |
| `targets/<program>/` | một engagement: scope, exchanges, packets, coverage |
| `docs/` | kiến trúc, playbook vận hành, scope & gates |
| `vendor/` | 9 repo tham khảo, chỉ đọc |

## Phanh tay

- Đổi `scope.toml` xong phải `scope-sync` lại, không thì 4 file scope lệch nhau.
- Sửa code trong `reconflow/` phải chạy lại bộ test; test dùng `.venv/bin/python` của `kestrel-skills`
  chỉ cho pytest, còn reconflow dùng `python3` hệ thống.
- Tiến trình cũ giữ port: `ss -lntp | grep 809` trước khi báo "đã chạy".

## Vault, HITL và dashboard

- Account vault mặc định `~/.kestrel/accounts.json` (0600). Không in password/token ra stdout;
  `accounts list` chỉ trả bản redacted.
- CAPTCHA không tự giải: `hitl list` → `hitl approve --answer ...` → `auth --action resume`.
- OOB hợp lệ khi có Interactsh hoặc `oob serve`; không có listener ⇒ `INCONCLUSIVE`.
- Dashboard chỉ bind `127.0.0.1`, cần `RECONFLOW_DASHBOARD_TOKEN`; không đưa hive token ra browser.
- `scoped-tool` không tự chạy nếu thiếu `--run`; nmap direct scan phải có `--allow-direct` có chủ đích.
