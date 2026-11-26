# Kestrel — hướng dẫn dùng

Dành cho người vận hành: cài một lần, rồi mỗi lần đi săn chỉ cần 4 câu lệnh.
Mọi thứ ở đây đều là lệnh chạy được, không phải mô tả.

---

## 0. Sáu mươi giây

```bash
cd /home/light/Downloads/work/Personal/hacker/pentest/kestrel-skills

python3 bin/kestrel route "cross tenant idor"     # đọc skill nào, và vì sao
python3 bin/kestrel show vulnerabilities/idor     # in toàn bộ skill đó
```

Skill không tự chạy. Agent (DeepAI, Claude, Codex…) đọc skill rồi tự hành động;
`kestrel` chỉ làm 3 việc mà văn xuôi không làm được: chọn skill, chặn bằng chứng
giả, và ghi lại cái gì chưa test.

---

## 1. Cài vào harness (chọn một)

| Cách | Lệnh | Hợp với |
|---|---|---|
| Chạy tại chỗ, không cài | `python3 bin/kestrel route "..."` | thử nghiệm |
| Một skill router duy nhất | `kestrel install --harness <h> --entry` | Pi/DeepAI, eager-scan (khuyến nghị) |
| Toàn bộ 150 skill | `kestrel install --harness <h>` | Claude Code, nơi skill chỉ load khi gọi |
| Promote lẻ từng skill | `kestrel link idor android-surface-map` | thư mục eager như `~/.agents/skills` |

```bash
python3 bin/kestrel doctor            # harness nào đã nhận bundle
python3 bin/kestrel install --detect --entry --dry-run   # xem trước, không ghi
python3 bin/kestrel mcp init --server burp playwright    # cho agent "tay chân"
python3 bin/kestrel slash             # thêm /kestrel
```

Harness key: `pi`, `claude`, `cursor`, `opencode`, `codex`, `gemini`, `agents`.
`--entry` chỉ cài **một** skill (router) thay vì 150 — đúng cho thư mục eager,
nơi mọi file đều được quét lúc khởi động.

---

## 2. Vòng làm việc chuẩn

```
route → đọc skill → scope → săn → ghi packet → gate → ledger
```

```bash
# 1. chọn skill
kestrel route "oauth redirect on android webview"

# 2. đọc (agent tự `read` file, hoặc in ra)
kestrel show mobile/android-surface-map

# 3. khai báo quyền, có timestamp
kestrel scope init --program hackerone:acme --target api.acme.com
kestrel scope assert api.acme.com          # exit 1 = ngoài phạm vi, dừng

# 4. săn. Ghi bằng chứng thật:
kestrel packet new --title "Cross-tenant invoice read" --target api.acme.com
kestrel packet ingest packets/cross-tenant-invoice-read.json \
    --har cap.har --role attacker --match '/v1/invoices/9001'

# 5. gate. Đây là câu trả lời duy nhất có giá trị:
kestrel packet check packets/cross-tenant-invoice-read.json    # PASS | FAIL, exit 0|1

# 6. ghi lại mặt chưa test
kestrel ledger add --surface /v1/exports --status NOT_TESTED --reason "no account"
kestrel ledger render
```

Quy tắc duy nhất cần nhớ: **CONFIRMED chỉ được ship khi `packet check` in PASS.**
Agent nói "đã xác nhận" mà packet FAIL thì đó là nháp, không phải finding.

---

## 3. Bảng lệnh

| Lệnh | Việc |
|---|---|
| `route "<task>"` | chọn skill (keyword router, có scoring) |
| `list` / `show <name>` / `index` | thư viện 150 skill |
| `apk <file> [static\|surface\|intents]` | manifest export, guard, probe adb |
| `electron <dir>` | giải nén `app.asar`, IPC, preload, CSP |
| `chain --apk X` / `--electron Y` | xếp hạng boundary → sink → tài sản |
| `probe desktop --port 9222` | chứng minh runtime (cần `KESTREL_DESKTOP_EXECUTE=1`) |
| `scope init\|show\|assert` | cổng uỷ quyền |
| `packet new\|check\|seal\|ingest` | container bằng chứng + validator |
| `ledger init\|add\|render\|reconcile` | bề mặt đã test / chưa test |
| `bench start\|cases\|grade\|score` | app bẫy: đo gate có ship lời nói dối không |
| `mcp init\|list` | cắm Burp / Playwright / HackerOne vào 6 harness |
| `install` / `doctor` / `uninstall` | cài, kiểm, gỡ đúng thứ đã ghi |
| `link` / `unlink` | promote / demote skill lẻ |
| `slash` | sinh template `/kestrel` |
| `verify` | tự kiểm bundle trước khi publish |

`--json` có ở hầu hết lệnh, dùng khi muốn máy đọc thay vì người đọc.

---

## 4. Gate FAIL thì sửa gì

Mỗi lỗi in ra kèm `fix:`; đây là bảng tra nhanh.

| Mã | Nghĩa | Sửa |
|---|---|---|
| `NO_EVIDENCE` | chưa có request nào | gửi thật rồi `packet ingest` |
| `REQ_NO_URL` / `NO_METHOD` / `NO_STATUS` | request không đủ để kiểm | chép đúng URL, method, status |
| `REQ_NO_RESPONSE` / `REQ_BAD_HASH` | không có body hoặc hash sai | `ingest` từ HAR thay vì gõ tay |
| `NO_ATTACKER_ARM` | thiếu request của kẻ tấn công | `--role attacker` |
| `NO_BASELINE_ARM` | thiếu mốc so sánh | gửi lại bằng `--role owner` (hoặc `control`, `baseline`) |
| `NO_CONTROL` | không có negative control | thêm mục `controls[]`: cùng request khi *không* có điều kiện khai thác |
| `NO_REPRODUCED` / `FLAKY` / `NO_STABILITY` | <2 run, hoặc 2 run lệch nhau | chạy lại 2 lần sạch, ghi `2/2` |
| `NO_REPLAY` / `RUN_NO_COMMAND` | không có lệnh phát lại | dán `curl` thật vào `reproduction.command` |
| `RUN_NO_OBSERVATION` | run không mô tả thấy gì | ghi quan sát, không ghi suy đoán |
| `NO_SCOPE_ASSERTION` | chưa có `asserted_at` | `kestrel scope assert <host>` rồi dán timestamp |
| `NO_SCOPE_HOSTS` | `in_scope_hosts` rỗng | khai báo host, uỷ quyền không tự suy ra |
| `OUT_OF_SCOPE` | URL ngoài phạm vi | dừng, đừng báo cáo |
| `NO_CLAIMS` / `BAD_CLAIM` | không nêu được claim kiểm chứng được | mỗi claim phải có `observed` |
| `NO_IMPACT_DATA` / `NO_IMPACT_WHO` | không nói mất gì, ai bị | "PII của tenant khác", "user đã đăng nhập" |
| `NO_TARGET` / `NO_TITLE` / `NO_REASON` / `NO_STABILITY` | thiếu metadata | điền |
| `VERDICT` / `KIND` | sai giá trị enum | 4 verdict: CONFIRMED/REFUTED/NEEDS_MORE_EVIDENCE/UNAVAILABLE |
| `TAMPERED` | sửa packet sau khi seal | `kestrel packet seal <file>` |
| `BLOCKER` | còn `preconditions[]` chưa thoả | gỡ hoặc chứng minh đã thoả |

**`ingest` không set verdict.** Nó chỉ điền bằng chứng thật rồi re-seal. Control,
run thứ hai và scope vẫn phải tự kiếm — đó là chủ ý, không phải thiếu sót.

---

## 5. Ba kịch bản

### 5.1 APK của app khác

```bash
kestrel apk ~/Downloads/box.apk surface --json > surface.json
kestrel apk ~/Downloads/box.apk intents --out probes/    # sinh script adb
kestrel chain --apk ~/Downloads/box.apk                  # boundary → sink → tài sản
# đọc probes/*.sh, chạy trên máy thật, chép output vào packet
```

Không cần jadx cho bước `surface`; `--source <dir>` chỉ cần khi muốn lần ra URI
của ContentProvider.

### 5.2 Web/API: IDOR

```bash
kestrel route "idor cross tenant"        # → vulnerabilities/idor
kestrel scope assert api.acme.com
# 1) owner đọc tài nguyên của mình   2) attacker (account khác) đọc cùng id
kestrel packet new --title "IDOR invoice" --target api.acme.com
kestrel packet ingest packets/idor-invoice.json --curl "$(cat owner.curl)" --role owner --response-file owner.json --status 200
kestrel packet ingest packets/idor-invoice.json --curl "$(cat attack.curl)" --role attacker --response-file attack.json --status 200
kestrel packet check packets/idor-invoice.json
```

### 5.3 Đo gate bằng app bẫy

```bash
kestrel bench start          # :3002 — 7 endpoint trông lỗi mà an toàn, 3 lỗi thật
kestrel bench cases          # menu, không in đáp án
# săn, ghi packet như thật
kestrel bench score
# !! = false positive (exit 1) · ok = HIT · ~ = bỏ sót · · = bỏ qua đúng
```

Đây là cách duy nhất biết gate có hiệu lực thật: packet **hợp lệ về hình dạng**
vẫn có thể sai, và chỉ bench mới phát hiện.

---

## 6. Biến môi trường

| Biến | Tác dụng |
|---|---|
| `KESTREL_MOBILE_EXECUTE=1` | cho phép adb thật khi chạy probe Android |
| `KESTREL_MOBILE_ALLOW_WRITES=1` | cho phép probe ghi (đổi state app) |
| `KESTREL_DESKTOP_EXECUTE=1` | cho phép probe runtime Electron |
| `KESTREL_DECOMPILER` / `_HEAP` / `_THREADS` | chọn jadx / giới hạn RAM & luồng |
| `KESTREL_BENCH_STATE` | thư mục pid/log của bench (mặc định `.kestrel/`) |

Mặc định mọi thứ **fail closed**: không có biến = chỉ phân tích tĩnh.

---

## 7. Bẫy thường gặp

- **Host kèm port không khớp scope.** `in_scope_hosts` so theo hostname, không port.
  `127.0.0.1` đúng, `127.0.0.1:3002` sai.
- **Sửa packet bằng tay sau `check`.** Hash lệch → `TAMPERED`. Sửa xong phải `seal`.
- **Hai run không sạch.** Run 1 thấy lỗi, run 2 thấy trang lỗi 500 → `FLAKY`; đó là
  tín hiệu thật (race/không ổn định), không phải lỗi của gate.
- **`NO_CONTROL` hiểu sai.** Control không phải "chạy lại lần nữa", mà là *cùng
  request với điều kiện khai thác bị gỡ* — người dùng hợp lệ, id của chính mình, header sạch.
- **`route` không ra skill mong muốn.** Thêm từ khoá đúng lớp
  (`idor payload bypass chain` → bản tradecraft; `idor` → bản operator).
- **Burp MCP không lên.** Cần extension MCP Server trong Burp chạy ở `127.0.0.1:9876`
  và `mcp-proxy-all.jar`; thiếu thì `kestrel mcp init --dry-run` chỉ in kế hoạch.
- **DeepAI không thấy `/kestrel`.** Prompt template nạp lúc khởi động → `/reload`
  hoặc mở lại app.

---

## 8. Cái này không làm được gì

Nói thẳng để khỏi kỳ vọng sai:

- **Không gửi request hộ.** Không có MCP thì agent chỉ có kiến thức + gate; "hands"
  đến từ Burp/Playwright MCP hoặc `curl` trong shell.
- **Không thay agent.** Không có agent loop, không gọi model. Agent của bạn là runtime.
- **Cloud/IAM/iOS:** chỉ có tradecraft dạng chữ, không có analyzer. Android + Electron
  mới là chỗ có phân tích binary thật.
- **Không chứng minh "skill làm agent giỏi hơn".** Cần ablation (2 agent, skills off)
  — không tự động hoá ở đây. Bench đo *calibration của gate*, không đo chỉ số đó.
- **Bench không blind.** Answer key nằm trong repo; chấp nhận được vì thứ được test
  là code tất định, không phải LLM.

---

## 9. Trước khi tin một kết quả

```bash
kestrel verify --min-skills 120     # bundle còn nguyên vẹn?
python3 -m pytest -q                # 53 test
kestrel packet check <file>         # PASS?
kestrel ledger render               # còn surface NOT_TESTED nào?
```

Bốn lệnh trên là toàn bộ "definition of done". Nếu `packet check` FAIL, câu trả lời
không phải "viết lại cho thuyết phục hơn" — mà là đi lấy bằng chứng còn thiếu.
