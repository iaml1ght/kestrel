## 1. Tóm tắt từng bộ

### Bộ 1: `kestrel-skills` ([README.md](file:///home/light/Downloads/work/Personal/hacker/pentest/kestrel-skills/README.md), [GUIDE.md](file:///home/light/Downloads/work/Personal/hacker/pentest/kestrel-skills/GUIDE.md))
Hệ thống **skill playbooks + binary analyzers + 3 cổng kiểm chứng cơ học (fail-closed gates)** cho AI agent (Python stdlib-only):
- **Knowledge (149 `SKILL.md`):** Chia 2 nhánh: *operator* (phương pháp + oracle) và *tradecraft* (payload/bypass/chain từ Claude-BugHunter), phủ Web/API, Protocols (GraphQL/OAuth/gRPC/WS), Frameworks, Cloud/IAM, Mobile, Desktop, Reporting. Mọi vuln skill kết thúc bằng **Proof Gate** (định nghĩa `CONFIRMED`, negative control, kill criteria).
- **3 Gates lõi:**
  - [scope.py](file:///home/light/Downloads/work/Personal/hacker/pentest/kestrel-skills/kestrel/scope.py): `kestrel-scope.json`, `out_of_scope` luôn thắng, xuất `Assertion` có timestamp.
  - [packet.py](file:///home/light/Downloads/work/Personal/hacker/pentest/kestrel-skills/kestrel/packet.py) + [ingest.py](file:///home/light/Downloads/work/Personal/hacker/pentest/kestrel-skills/kestrel/ingest.py): Container JSON `kestrel.finding/1` chống báo cáo ảo. `CONFIRMED` bắt buộc có ≥2 arms (`attacker` + `owner|control|baseline`), ≥1 negative `controls[]`, tái lập sạch `≥2/2`, `scope.asserted_at`, `impact.data/who`, `claims[]` có `observed`, và chống sửa tay bằng `packet_sha256`. Hỗ trợ ingest từ HAR / `curl` / raw Burp request.
  - [ledger.py](file:///home/light/Downloads/work/Personal/hacker/pentest/kestrel-skills/kestrel/ledger.py): Sổ độ phủ `coverage.json` (`PROVEN`, `KILLED`, `CLEAN`, `BLOCKED`, `NOT_TESTED`, `OUT_OF_SCOPE`), đối chiếu 2 chiều với packets (`reconcile`), sổ trống tự báo *"NOTHING WAS TESTED"*.
- **Analyzers, Router & Calibration:**
  - [routes.py](file:///home/light/Downloads/work/Personal/hacker/pentest/kestrel-skills/kestrel/routes.py): Keyword router tất định, không cần LLM/embedding.
  - Mobile (`kestrel/mobile/`): AXML/DEX/static rules/reachability/intent fuzzer/Frida harness/WebView bridge.
  - Desktop (`kestrel/desktop/`): ASAR unpacker, Electron static rules, CDP runtime probes (opt-in qua env flag).
  - [chains.py](file:///home/light/Downloads/work/Personal/hacker/pentest/kestrel-skills/kestrel/chains.py): Xếp hạng giả thuyết `boundary → sink → asset` theo `(impact * likelihood * prior_weight) / cost_minutes` kèm `cheapest_probe` và `kill_criteria`.
  - `bench` (trap app 10 endpoints: 7 bẫy FP, 3 lỗi thật), `mcp` (wire Burp/Playwright/HackerOne), `install`/`link`/`slash`/`doctor`.
- **Khoảng trống:** Không tự chạy recon mạng, không có state/delta tracking giữa các lần quét, `chains.py` mới chỉ hỗ trợ Android/Electron, `scope.py` chưa có tầng bảo vệ mạng (private IP, redirect hop, rate limit).

---

### Bộ 2: `reconflow` ([README.md](file:///home/light/.deepai-code/scratch/2026-11-25-h-n-u-m-l-cdf8b6dd/reconflow/README.md), [pipeline.py](file:///home/light/.deepai-code/scratch/2026-11-25-h-n-u-m-l-cdf8b6dd/reconflow/reconflow/pipeline.py))
**Scope-gated automated recon pipeline** cho Web/API (Python 3.11+ stdlib-only, không phải bộ markdown skills):
- **Executable Scope & Network Safety ([core.py](file:///home/light/.deepai-code/scratch/2026-11-25-h-n-u-m-l-cdf8b6dd/reconflow/reconflow/core.py), [net.py](file:///home/light/.deepai-code/scratch/2026-11-25-h-n-u-m-l-cdf8b6dd/reconflow/reconflow/net.py)):** `scope.toml` fail-closed (`authorized = false` → exit 2 trước khi mở socket), `exclude` thắng `include`, chặn private/non-global IP ở bước `resolve`, kiểm tra lại scope ở **từng redirect hop**, per-host token-bucket `RateLimiter`, không dùng shell string khi gọi binary ngoài, tự redact secret.
- **8-stage Pipeline ([adapters.py](file:///home/light/.deepai-code/scratch/2026-11-25-h-n-u-m-l-cdf8b6dd/reconflow/reconflow/adapters.py), [techdb.py](file:///home/light/.deepai-code/scratch/2026-11-25-h-n-u-m-l-cdf8b6dd/reconflow/reconflow/techdb.py)):**
  1. `passive`: `subfinder` + `crt.sh` + seed hosts/apex.
  2. `resolve`: DNS concurrent có wall-clock cap + lọc public IP (`enforce_ips` tùy chọn).
  3. `probe`: `httpx` JSON (fallback stdlib), fingerprint header/body (`HIGH_VALUE` stack như Grafana, Jenkins, Keycloak, Swagger/OpenAPI, GraphQL, Vault...).
  4. `urls`: `katana`, `gau`, `/robots.txt`, `/sitemap.xml`.
  5. `js`: Tải JS cùng scope, trích xuất endpoint paths, URLs, secret patterns và named credentials (`hostKey`, `apiToken`...).
  6. `chain` (read-only auth differential): GET các endpoint ưu tiên để harvest credential → so sánh anonymous GET (`401/403`) vs GET có `Authorization: Bearer` / `X-Api-Key` cùng host (`401/403 -> 2xx`), budget cap `max_requests=40`, cấm POST/cross-host.
  7. `scan`: `nuclei` tag hẹp không xâm lấn (`tech`, `exposure`, `misconfig`), loại trừ `intrusive`/`fuzz`/`brute-force`/`dos`/`default-login`.
  8. `persist` ([state.py](file:///home/light/.deepai-code/scratch/2026-11-25-h-n-u-m-l-cdf8b6dd/reconflow/reconflow/state.py), [report.py](file:///home/light/.deepai-code/scratch/2026-11-25-h-n-u-m-l-cdf8b6dd/reconflow/reconflow/report.py)): Lưu SQLite WAL (`state.db`), tính **delta** (`new_assets`, `changed_assets`, `new_urls`), chấm điểm ưu tiên asset, xuất `report-*.md` và `report-*.jsonl`.
- **Khoảng trống:** Chỉ sinh *leads/signals* (không chứng minh impact/control/reproducibility), không có playbook khai thác sâu (IDOR 2-account, OAuth, GraphQL authz, race, logic, mobile/desktop), không render JS (thiếu SPA runtime routes), không có sổ theo dõi bề mặt manual testing.

---

## 2. Phân tách phần tinh túy & điểm xung đột cần xử lý

| Trục | Lấy từ `reconflow` | Lấy từ `kestrel-skills` | Lưu ý xung đột khi ghép |
|---|---|---|---|
| **Scope & Safety** | `scope.toml` (`authorized`, `allow_private`, `enforce_ips`, redirect re-check, `RateLimiter`) | `Assertion` có timestamp + check scope khi `packet ingest`/`check` | **Khác biệt ngữ nghĩa:** `reconflow` phân biệt `*.a.com` (chỉ subdomain), `a.com` (apex+sub), `exact:api.a.com`; còn `kestrel` cho `*.a.com` khớp cả apex và bare `api.a.com` khớp cả `*.api.a.com`. Cần chọn `scope.toml` làm **Single Source of Truth** và sinh `kestrel-scope.json` có cảnh báo/map chặt `exact:`. |
| **Discovery & Delta** | 8 stages tự động + SQLite `state.db` diff (`new`/`changed` assets & URLs) + priority score | `kestrel apk` / `kestrel electron` (cho program có mobile/desktop) + Playwright/Burp MCP (bù điểm mù SPA của `reconflow`) | Không dùng skill recon dạng prose của Kestrel chạy tay lại việc `reconflow` đã tự động hóa an toàn. |
| **Triage & Chain** | `js` endpoint/credential mining + read-only `auth_differential` (401/403 → 2xx) | `routes.py` (chọn skill theo tech/surface) + `chains.py` (mô hình `boundary→sink→asset`, `cheapest_probe`, `kill_criteria`) | Mọi `auth_differential` hoặc `nuclei` hit từ `reconflow` **chỉ là draft `NEEDS_MORE_EVIDENCE`**, không bao giờ tự thành `CONFIRMED`. |
| **Exploit & Hands** | — | 149 playbooks (operator + tradecraft) + Burp/Playwright/HackerOne MCP + 2-account discipline | Giữ nghiêm rule fail-closed: mọi probe ghi/runtime vẫn phải opt-in rõ ràng. |
| **Proof & Coverage** | `report-*.jsonl` machine-readable | `packet` (`ingest` + `seal` + `check`), `ledger` (`NOT_TESTED` → `PROVEN`/`KILLED`/`CLEAN`/`BLOCKED` + `reconcile`), `bench` | Tự động đổ top leads từ `report-*.jsonl` thành hạt giống `NOT_TESTED` trong `coverage.json` để không bỏ sót surface. |

---

## 3. Plan Workflow Hunt Bug Bounty Hợp Nhất (6 Phases)

```mermaid
flowchart LR
    P0["P0: Brief & Unified Scope\n(scope.toml -> kestrel-scope.json)"] --> P1["P1: Auto Recon & Delta\n(reconflow + SQLite state.db)"]
    P0 --> P1B["P1b: Binary Surface (nếu có)\n(kestrel apk / electron)"]
    P1 --> P2["P2: Triage & Routing Bridge\n(jsonl -> ledger NOT_TESTED\n+ kestrel route + draft packets)"]
    P1B --> P2
    P2 --> P3["P3: Targeted Hunt\n(Kestrel playbooks + Burp/Playwright\n+ 2-account probes)"]
    P3 --> P4["P4: Fail-Closed Proof Gate\n(packet ingest -> control -> 2/2\n-> packet check PASS -> ledger reconcile)"]
    P4 --> P5["P5: Report & Weekly Delta Loop\n(Report từ packet + coverage.md)"]
    P5 -.->|"Chạy định kỳ / khi có release mới"| P1
```

### Phase 0 — Engagement Brief & Unified Scope Gate
1. Khởi tạo thư mục target `targets/<program>/`.
2. Đọc [hunt-brief/SKILL.md](file:///home/light/Downloads/work/Personal/hacker/pentest/kestrel-skills/skills/core/hunt-brief/SKILL.md): chốt danh sách tài khoản kiểm thử (2 account cùng role cho IDOR/BOLA, 2 role cho privilege escalation, 2 tenant nếu có), giới hạn blast-radius (cấm delete/pay/email prod), và điều kiện dừng.
3. Tạo **`scope.toml`** làm nguồn sự thật duy nhất (copy nguyên văn in-scope/out-of-scope từ trang program, giữ `authorized = false` cho tới khi kiểm tra xong, đặt `requests_per_second` đúng quy định program).
4. Sinh đồng bộ **`kestrel-scope.json`** từ `scope.toml` (map `include`/`exclude`, gắn `program` và `note`), rồi chạy `reconflow scope` + `kestrel scope assert` để khóa phạm vi.

### Phase 1 — Automated Recon, Delta & Binary Intake
- **Luồng Web/API (`reconflow`):**
  - Chạy `reconflow run --config scope.toml` (hoặc `--passive-only` trước nếu program nhạy cảm).
  - Xuất `state.db`, `report-<run>.md`, `report-<run>.jsonl`.
  - **Bù điểm mù SPA:** Với top 3–5 web app có điểm cao (Next.js/React/Vue/Angular), dùng Playwright/Burp MCP duyệt tay các luồng chính (login, settings, billing, export) để thu HAR và API routes runtime mà crawler tĩnh không thấy.
- **Luồng Mobile / Desktop (`kestrel`, nếu nằm trong scope):**
  - Chạy `kestrel apk <app.apk> surface` + `kestrel chain --apk <app.apk>` hoặc `kestrel electron <dir>` + `kestrel chain --electron <dir>`.

### Phase 2 — Triage Bridge (Reconflow Output → Kestrel Input)
Chuyển dữ liệu từ `report-<run>.jsonl` sang cấu trúc làm việc của Kestrel (không đọc thủ công hàng nghìn dòng):
1. **Seed Coverage Ledger (`coverage.json`):**
   - Đẩy các `asset` có `new=true`, `changed=true`, hoặc `score` top-N (ví dụ top 20) + các nhóm parameterised URLs/JS endpoints nhạy cảm (`/api/`, `/graphql`, `/admin`, `/oauth`, `/export`) vào `kestrel ledger` với trạng thái `NOT_TESTED`.
2. **Tech-to-Skill Routing (`kestrel route`):**
   - Map `asset.tech[]` và URL hints sang đúng bộ playbook (ví dụ: `GraphQL` → `protocols/graphql`, `Next.js` → `frameworks/nextjs`, `Keycloak`/`/oauth` → `protocols/oauth`, `SwaggerUI`/`OpenAPI` → `api/api-spec-testing`, `Grafana`/`Jenkins` → `technologies/*`).
3. **Pre-draft Hypothesis & Draft Packets:**
   - Mọi `auth_differential` và `nuclei` severity `medium+` từ `reconflow` tự sinh một packet nháp trạng thái **`NEEDS_MORE_EVIDENCE`** với `gap` rõ ràng (ví dụ: *"xác nhận endpoint trả dữ liệu riêng tư của user/tenant khác và bổ sung negative control"*).
   - Xếp hàng ưu tiên theo tư duy `chains.py`: **Delta mới/thay đổi + Auth/AuthZ (2-account) > Auth differential / Client secrets > High-value tech / API spec > Injection**.

### Phase 3 — Targeted Exploitation ("Hands" + Falsify-First)
Với từng hàng `NOT_TESTED` có độ ưu tiên cao nhất trong `coverage.json`:
1. Chạy `kestrel route "<surface + hypothesis>"` → đọc bản **operator** trước để nắm oracle & kill criteria; chỉ mở bản **tradecraft** khi cần payload/bypass cụ thể.
2. Thực thi probe rẻ nhất có thể bác bỏ giả thuyết (*cheapest discriminating probe*) qua Burp MCP, Playwright MCP, hoặc `curl` có tuân thủ rate limit.
3. Ghi lại toàn bộ traffic thật (HAR từ Burp/Playwright hoặc raw request + response file) cho cả **2 nhánh**: `role=owner/baseline` và `role=attacker`, cộng thêm **negative control** (request sạch hoặc không có điều kiện khai thác).
4. Nếu đụng kill criteria → dừng ngay, cập nhật `ledger` sang `KILLED` (kèm lý do cụ thể) hoặc `CLEAN`; nếu thiếu tài khoản/thiết bị → `BLOCKED`. Không "cố đấm ăn xôi" trên một giả thuyết đã chết.

### Phase 4 — Fail-Closed Proof Gate & Reconciliation
Không có finding nào được phép viết thành báo cáo nếu chưa qua 4 lệnh khóa:
1. `kestrel packet ingest packets/<id>.json --har ... --role owner` và `--role attacker` (tự kiểm scope, tự tính `response_sha256`, ghi provenance `captured_via`/`captured_at`).
2. Tái lập độc lập lần 2 từ trạng thái sạch để đạt `reproduction.runs >= 2` và `stability = "2/2"`, điền `controls[]`, `claims[]`, `impact.data/who`, `scope.asserted_at`, rồi `kestrel packet seal`.
3. `kestrel packet check packets/<id>.json` phải trả **`PASS` (exit 0)**. Nếu `FAIL` → quay lại Phase 3 lấy đúng bằng chứng bị thiếu (tuyệt đối không sửa lời văn cho qua).
4. Cập nhật `ledger` (`PROVEN` trỏ về file packet) → chạy `kestrel ledger reconcile` để đảm bảo 100% khớp 2 chiều giữa `packets/` và `coverage.json`.

### Phase 5 — Reporting & Continuous Delta Loop
1. Chỉ dùng các packet đã `PASS` để viết báo cáo theo `skills/reporting/writing-the-report` và chuẩn hóa CVSS/impact theo `skills/reporting/severity-calibration` (mọi số liệu, URL, status, excerpt trích trực tiếp từ packet, không viết theo trí nhớ).
2. Xuất `kestrel ledger render > coverage.md` để lưu lại phần đã test, phần `KILLED`, và các `BLOCKED`/`NOT_TESTED` (hữu ích cho vòng săn sau hoặc báo cáo pentest).
3. **Vòng lặp định kỳ (hàng tuần / khi target release):** Chạy lại `reconflow run --config scope.toml` dùng chung `state.db` → chỉ đưa phần **delta** (`new_assets`, `changed_assets`, `new_urls`) vào Phase 2 để săn liên tục mà không làm lại từ đầu.

---

## 4. Cấu trúc Workspace đề xuất & Lộ trình triển khai (khi bạn cho phép code)

### Cấu trúc thư mục cho mỗi chương trình
```text
targets/<program>/
├── scope.toml              # Single source of truth (reconflow format)
├── kestrel-scope.json      # Generated từ scope.toml (không sửa tay)
├── notes.md                # Accounts A/B, roles, blast-radius rules, exit condition
├── recon/
│   ├── state.db            # SQLite WAL cho delta giữa các lần chạy
│   └── recon-out/          # report-<run>.md, report-<run>.jsonl, reconflow.log
├── captures/               # HAR / raw HTTP / curl responses để ingest
├── packets/                # kestrel.finding/1 JSON packets
├── coverage.json           # Kestrel ledger (seeded từ reconflow + cập nhật khi hunt)
└── reports/                # Báo cáo cuối cùng xuất từ packet đã PASS
```

### 3 mảnh ghép kỹ thuật tối thiểu cần viết (nếu triển khai)
Giữ nguyên 2 repo gốc sạch sẽ, chỉ thêm **1 lớp glue mỏng (~200–300 dòng Python stdlib-only)** để tránh phình codebase:
1. **`scope-sync`:** Chuyển `scope.toml` → `kestrel-scope.json`, giữ nguyên strictness (cảnh báo nếu có `exact:` hoặc `*.domain` bị nới rộng ngữ nghĩa ở phía Kestrel, hoặc nâng cấp `_pattern_match` của Kestrel hỗ trợ `exact:` và phân biệt `*.` vs apex).
2. **`recon-to-kestrel` importer:** Đọc `report-<run>.jsonl` mới nhất → tự động:
   - Seed top priority / delta assets & sensitive URLs vào `coverage.json` (`NOT_TESTED`, không ghi đè các surface đã `PROVEN`/`KILLED`/`CLEAN`).
   - Chạy `kestrel route` theo `tech[]` + URL patterns để in bảng *Hunt Queue* (asset → top skills → lý do).
   - Tạo sẵn draft packet `NEEDS_MORE_EVIDENCE` cho `auth_differential` và `nuclei` findings `medium+`.
3. **1 Entry Skill / Slash Workflow (`/hunt`):** Gom trình tự 6 Phase trên thành 1 playbook điều phối ngắn cho agent, kiểm định gate trước bằng `kestrel bench` để đảm bảo tỷ lệ false positive = 0%.

Bạn muốn mình điều chỉnh điểm nào trong plan (ví dụ: ưu tiên web/API thuần hay cả Android/Electron, muốn giữ 2 repo riêng kèm glue script hay gộp vào 1 repo) trước khi bước sang triển khai?
