"""Single-page workbench HTML/CSS/JS for the full kestrel-hunt lifecycle.

Zero external dependencies, zero page reloads, zero unnecessary animations,
keyboard-navigable (keys 1-9, [, ], ?), and diff-gated DOM updates so background
polling never flickers or steals focus.
"""
from __future__ import annotations

PAGE = r"""<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>kestrel-hunt / workbench</title>
<style>
:root{
  --bg:#0b0e14;--bg2:#10151f;--card:#151b26;--card2:#1b2331;--line:#263142;--line2:#334258;
  --txt:#e6edf6;--dim:#8b9bb0;--mut:#64748b;
  --ok:#2ea043;--okbg:#112619;--okbd:#2ea04366;
  --bad:#e05252;--badbg:#2a1416;--badbd:#e0525266;
  --warn:#d29922;--warnbg:#292011;--warnbd:#d2992266;
  --info:#6ea8fe;--infobg:#132036;--acc:#7c5cff;--accbg:#7c5cff1f;
  --mono:ui-monospace,"JetBrains Mono",Menlo,Consolas,monospace;
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--txt);font:13.5px/1.5 var(--sans)}
code,pre,input,select,textarea,button,.mono,.chip{font-family:var(--mono)}
a{color:var(--info);text-decoration:none}
a:hover{text-decoration:underline}

/* Header & Stepper */
header{position:sticky;top:0;z-index:30;background:#0b0e14f5;border-bottom:1px solid var(--line);padding:10px 16px}
.top-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px}
.brand{font-weight:700;font-size:15px;letter-spacing:-.2px;margin-right:4px}
.brand span{color:var(--acc)}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:6px;border:1px solid var(--line);background:var(--card);font-size:11.5px;font-family:var(--mono)}
.pill.ok{border-color:var(--okbd);background:var(--okbg);color:#7ce38b}
.pill.bad{border-color:var(--badbd);background:var(--badbg);color:#ff9b98}
.pill.warn{border-color:var(--warnbd);background:var(--warnbg);color:#f0c36d}
.pill.info{border-color:#6ea8fe55;background:var(--infobg);color:var(--info)}
.grow{flex:1}

.nav{display:flex;gap:4px;flex-wrap:wrap}
.tab{display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:7px;border:1px solid var(--line);
  background:var(--card);color:var(--dim);font-size:12px;cursor:pointer;font-family:var(--sans)}
.tab:hover{border-color:var(--line2);color:var(--txt)}
.tab.active{background:var(--accbg);border-color:var(--acc);color:#fff;font-weight:600}
.tab .k{font-family:var(--mono);font-size:10.5px;padding:0 4px;border-radius:4px;background:#ffffff10;color:var(--dim)}
.tab.active .k{background:var(--acc);color:#fff}
.tab .dot{width:7px;height:7px;border-radius:99px;background:var(--mut)}
.tab .dot.ok{background:var(--ok)}
.tab .dot.warn{background:var(--warn)}
.tab .dot.bad{background:var(--bad)}

/* Global Alert Banner */
.banner{margin:12px 16px 0;padding:10px 14px;border-radius:8px;border:1px solid var(--badbd);background:var(--badbg);color:#ffb3b0;font-size:12.5px;display:none}
.banner.show{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.banner.warn{border-color:var(--warnbd);background:var(--warnbg);color:#f4cf7a}

/* Layout */
main{max-width:1320px;margin:0 auto;padding:14px 16px 72px}
.screen{display:none;gap:14px}
.screen.active{display:grid}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
@media(max-width:900px){.grid2,.grid3{grid-template-columns:1fr}}

.card{border:1px solid var(--line);border-radius:10px;background:var(--card);padding:14px}
.card.a{border-left:3px solid var(--info)}
.card.b{border-left:3px solid var(--bad)}
.card.warn{border-color:var(--warnbd);background:var(--warnbg)}
.card.bad{border-color:var(--badbd);background:var(--badbg)}
.card h3{margin:0 0 10px;font-size:12px;text-transform:uppercase;letter-spacing:.5px;color:var(--dim);display:flex;align-items:center;gap:8px}
.card h3 b{color:var(--txt)}
.sec{font-size:11.5px;text-transform:uppercase;letter-spacing:.6px;color:var(--dim);margin:4px 0 -4px}

/* Inputs & Buttons */
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px}
.row:last-child{margin-bottom:0}
label.lbl{display:block;font-size:11.5px;color:var(--dim);margin:8px 0 4px}
input,select,textarea{background:var(--card2);border:1px solid var(--line);color:var(--txt);border-radius:7px;padding:7px 10px;font-size:12.5px;width:100%}
textarea{min-height:76px;resize:vertical}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--acc)}
input[type=checkbox]{width:auto;margin:0}
.w-auto{width:auto}
.w-sm{max-width:160px}
.w-md{max-width:260px}

button{background:var(--card2);border:1px solid var(--line);color:var(--txt);border-radius:7px;padding:7px 12px;font-size:12.5px;cursor:pointer;white-space:nowrap}
button:hover:not(:disabled){border-color:var(--acc)}
button:disabled{opacity:.42;cursor:not-allowed}
button.primary{background:var(--acc);border-color:var(--acc);color:#fff;font-weight:600}
button.ok{background:var(--okbg);border-color:var(--okbd);color:#7ce38b}
button.danger{background:var(--badbg);border-color:var(--badbd);color:#ff9b98}
button.sm{padding:4px 9px;font-size:11.5px}

/* Tables & Lists */
table.tbl{width:100%;border-collapse:collapse;font-size:12px}
.tbl th,.tbl td{text-align:left;padding:7px 8px;border-bottom:1px solid #ffffff0d;vertical-align:top}
.tbl th{color:var(--dim);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.4px}
.tbl tr:hover td{background:#ffffff05}
.tbl .num{font-family:var(--mono);text-align:right;white-space:nowrap}
.scroll{max-height:380px;overflow:auto;border:1px solid var(--line);border-radius:8px;background:var(--bg2)}

/* Triangle Board */
.board{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
@media(max-width:1000px){.board{grid-template-columns:1fr 1fr}}
@media(max-width:620px){.board{grid-template-columns:1fr}}
.arm{border:1px solid var(--line);border-radius:10px;background:var(--card);padding:11px;min-height:145px}
.arm .k{font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--dim);margin-bottom:2px}
.arm .v{font-size:11px;color:var(--dim);margin-bottom:6px}
.arm.pass{border-color:var(--ok);background:var(--okbg)}
.arm.fail{border-color:var(--bad);background:var(--badbg)}
.arm.ctrl{border-color:var(--warn);background:var(--warnbg)}
.status{font-family:var(--mono);font-size:20px;font-weight:700;margin-bottom:4px}

pre.body,.term{margin:0;font-size:11.5px;background:#070a0f;border:1px solid var(--line);border-radius:8px;padding:10px;
  max-height:240px;overflow:auto;white-space:pre-wrap;word-break:break-all;color:#cbd5e1}
.term{max-height:340px;font-size:12px}
.term .p{color:#7ce38b}.term .f{color:#ff9b98}
.chip{display:inline-block;font-size:11px;color:var(--info);background:#6ea8fe14;border:1px solid #6ea8fe40;
  border-radius:5px;padding:1px 6px;cursor:pointer}
.verdict{border-radius:10px;padding:12px 14px;border:1px solid var(--line);background:var(--card)}
.verdict.CONFIRMED{border-color:var(--ok);background:var(--okbg)}
.verdict.INCONCLUSIVE{border-color:var(--warn);background:var(--warnbg)}
.verdict h2{margin:0 0 6px;font-size:15px;font-family:var(--mono)}
.chk{display:flex;gap:8px;font-size:12px;padding:2px 0;font-family:var(--mono)}
.chk.y i{color:#7ce38b;font-style:normal}.chk.n i{color:#ff9b98;font-style:normal}

ul.veh{list-style:none;margin:8px 0 0;padding:0;display:grid;gap:5px}
ul.veh li{border:1px solid var(--line);border-radius:7px;padding:6px 8px;font-family:var(--mono);font-size:11px;display:flex;gap:8px;cursor:pointer}
ul.veh li.sel{border-color:var(--acc);background:var(--accbg)}

.muted{color:var(--dim)}
.badtxt{color:#ff9b98}
.oktxt{color:#7ce38b}
.warntxt{color:#f0c36d}

/* Status Footer Bar */
footer.bar{position:fixed;bottom:0;left:0;right:0;z-index:25;background:#0b0e14f5;border-top:1px solid var(--line);
  padding:8px 16px;display:flex;gap:10px;align-items:center;font-size:12px}
.kbd-help{position:fixed;right:16px;bottom:48px;z-index:40;width:340px;display:none}
.kbd-help.show{display:block}
</style>
</head>
<body>
<header>
  <div class="top-row">
    <div class="brand">kestrel<span>/</span>hunt</div>
    <div id="hdr-scope" class="pill">đang tải…</div>
    <div id="hdr-proxy" class="pill">proxy…</div>
    <div id="hdr-inst" class="pill">instruments…</div>
    <div class="grow"></div>
    <button class="sm" onclick="toggleKbd()" title="Phím tắt (?)">? Phím tắt</button>
  </div>
  <nav class="nav" id="nav"></nav>
</header>

<div id="global-banner" class="banner"></div>

<main>
  <!-- 1. SCOPE -->
  <section class="screen active" id="scr-scope">
    <div class="grid2">
      <div class="card">
        <h3><b>1. Scope & Authorization</b></h3>
        <div id="scope-meta" class="mono" style="font-size:12px">đang tải…</div>
      </div>
      <div class="card">
        <h3><b>Thử host (<code>reconflow scope --host</code>)</b></h3>
        <div class="row">
          <input id="scope-test-host" placeholder="ví dụ: 127.0.0.1 hoặc x.example.com" autocomplete="off">
          <button class="primary" onclick="checkScopeHost()">Kiểm tra host</button>
        </div>
        <div id="scope-test-out" class="term" style="min-height:68px">Nhập host để kiểm tra allowlist/excludelist.</div>
      </div>
    </div>
    <div class="grid2">
      <div class="card">
        <h3>Include patterns</h3>
        <div id="scope-inc"></div>
      </div>
      <div class="card">
        <h3>Exclude patterns</h3>
        <div id="scope-exc"></div>
      </div>
    </div>
    <div class="card">
      <h3><b>Đồng bộ Scope (<code>scope-sync</code>)</b></h3>
      <div class="row">
        <button class="primary" onclick="runScopeSync()">Chạy scope-sync</button>
        <span class="pill warn">Cảnh báo: Không sửa tay file đã sinh — mọi thay đổi phải sửa từ scope.toml rồi chạy lại scope-sync.</span>
      </div>
      <div id="scope-sync-files" class="scroll" style="margin-top:8px"></div>
    </div>
  </section>

  <!-- 2. PROXY -->
  <section class="screen" id="scr-proxy">
    <div class="card">
      <h3><b>2. Gatekeeper Proxy</b></h3>
      <div class="row">
        <div id="proxy-summary" class="mono" style="font-size:12.5px">đang tải…</div>
        <div class="grow"></div>
        <button id="btn-proxy-start" class="ok" onclick="proxyControl('start')">Bật Gatekeeper</button>
        <button id="btn-proxy-stop" class="danger" onclick="proxyControl('stop')">Tắt Gatekeeper</button>
      </div>
    </div>
    <div class="card">
      <h3><b>Lịch sử <code>/_gatekeeper/history</code></b> (Authorization/Cookie đã redact)</h3>
      <div class="row">
        <input id="px-q" placeholder='HTTPQL: req.host.eq:"127.0.0.1" resp.code.eq:200 req.path.cont:"/api" req.method.eq:GET' autocomplete="off">
        <select id="px-limit" class="w-auto">
          <option value="20">20 / trang</option>
          <option value="50">50 / trang</option>
          <option value="100">100 / trang</option>
        </select>
        <button class="primary" onclick="loadProxyHistory(1)">Lọc</button>
        <button onclick="pxPage(-1)" id="px-prev">◀ Trước</button>
        <span id="px-page-info" class="mono muted" style="font-size:12px">trang 1</span>
        <button onclick="pxPage(1)" id="px-next">Sau ▶</button>
      </div>
      <div class="scroll" id="px-table"></div>
      <div id="px-detail" style="margin-top:10px"></div>
    </div>
  </section>

  <!-- 3. RECON -->
  <section class="screen" id="scr-recon">
    <div class="grid2">
      <div class="card">
        <h3><b>3. Chạy Recon (<code>reconflow run</code>)</b></h3>
        <div class="row" id="recon-stages-box"></div>
        <div class="row">
          <label class="row w-auto" style="margin:0;cursor:pointer">
            <input type="checkbox" id="recon-passive-only"> <span>Chỉ passive (<code>--passive-only</code>)</span>
          </label>
          <div class="grow"></div>
          <button class="primary" id="btn-recon-run" onclick="runRecon()">▶ Chạy Recon qua Gatekeeper</button>
        </div>
        <div id="recon-progress" class="scroll" style="padding:8px;margin-top:8px"></div>
      </div>
      <div class="card">
        <h3><b>Bridge <code>recon-to-kestrel</code></b></h3>
        <label class="lbl">Chọn report-*.jsonl</label>
        <div class="row">
          <select id="recon-report-sel" onchange="loadReportPreview()"></select>
          <button onclick="refreshReports()">Làm mới</button>
        </div>
        <label class="lbl">Target label (tuỳ chọn)</label>
        <div class="row">
          <input id="recon-target-lbl" placeholder="tự suy ra từ URL nếu để trống">
          <button class="primary" onclick="runBridge()">Chạy recon-to-kestrel</button>
        </div>
        <div id="bridge-out" class="term" style="margin-top:8px;min-height:90px">Chờ chạy recon-to-kestrel…</div>
      </div>
    </div>
    <div class="card">
      <h3><b>Xem <code>report-*.jsonl</code></b></h3>
      <div class="row">
        <select id="rep-type" class="w-auto" onchange="renderReportRows()">
          <option value="">Tất cả loại</option>
          <option value="asset">asset</option>
          <option value="url">url</option>
          <option value="finding">finding</option>
          <option value="auth_differential">auth_differential</option>
          <option value="secret">secret</option>
        </select>
        <input id="rep-search" placeholder="lọc URL / host / template…" oninput="renderReportRows()">
      </div>
      <div class="scroll" id="rep-table"></div>
    </div>
    <div class="card">
      <h3><b>Hàng đợi ưu tiên (<code>priority-ranking.json</code>) kèm điểm & lý do</b></h3>
      <div class="scroll" id="recon-ranking"></div>
    </div>
  </section>

  <!-- 4. HÀNG ĐỢI -->
  <section class="screen" id="scr-queue">
    <div class="card">
      <h3><b>4. Hàng đợi Surface</b></h3>
      <div class="row" id="q-filters">
        <button class="sm active" data-st="" onclick="setQStatus('')">Tất cả</button>
        <button class="sm" data-st="NOT_TESTED" onclick="setQStatus('NOT_TESTED')">NOT_TESTED</button>
        <button class="sm" data-st="CLEAN" onclick="setQStatus('CLEAN')">CLEAN</button>
        <button class="sm" data-st="KILLED" onclick="setQStatus('KILLED')">KILLED</button>
        <button class="sm" data-st="BLOCKED" onclick="setQStatus('BLOCKED')">BLOCKED</button>
        <button class="sm" data-st="PROVEN" onclick="setQStatus('PROVEN')">PROVEN</button>
        <button class="sm" data-st="OUT_OF_SCOPE" onclick="setQStatus('OUT_OF_SCOPE')">OUT_OF_SCOPE</button>
        <input id="q-search" placeholder="lọc theo URL / skill / lý do…" oninput="renderQueue()" style="max-width:280px;margin-left:auto">
      </div>
      <div id="q-counts" class="mono muted" style="font-size:11.5px;margin-bottom:8px"></div>
      <div class="scroll" style="max-height:520px" id="q-table"></div>
    </div>
  </section>

  <!-- 5. TAM GIÁC -->
  <section class="screen" id="scr-triangle">
    <div class="grid2">
      <div class="card a">
        <h3>nhánh <b>owner</b> — nạn nhân (mặc định)</h3>
        <div class="row">
          <input id="ea" placeholder="email nạn nhân" autocomplete="off">
          <input id="pa" type="password" placeholder="mật khẩu" autocomplete="off">
          <button onclick="login('owner')">đăng nhập</button>
        </div>
        <div class="who" id="wa">chưa đăng nhập</div>
        <ul class="veh" id="va"></ul>
      </div>
      <div class="card b">
        <h3>nhánh <b>attacker</b> — kẻ đọc trộm (mặc định)</h3>
        <div class="row">
          <input id="eb" placeholder="email attacker" autocomplete="off">
          <input id="pb" type="password" placeholder="mật khẩu" autocomplete="off">
          <button onclick="login('attacker')">đăng nhập</button>
        </div>
        <div class="who" id="wb">chưa đăng nhập</div>
      </div>
    </div>

    <div class="card">
      <h3><b>Tài khoản & Cặp kiểm thử (hỗ trợ > 2 cặp acc)</b></h3>
      <div class="grid2">
        <div>
          <label class="lbl">Thêm tài khoản / session phụ (token lưu tại server, chỉ hiện dạng rút gọn)</label>
          <div class="row">
            <input id="acc-slot" placeholder="tên slot (vd: attacker_2, owner_2)" class="w-sm" autocomplete="off">
            <input id="acc-email" placeholder="email / nhãn" class="w-md" autocomplete="off">
            <input id="acc-token" type="password" placeholder="Bearer JWT / token (hoặc để trống nếu login)" autocomplete="off">
            <button onclick="addExtraAccount()">+ Lưu slot</button>
          </div>
          <div id="acc-list" class="mono" style="font-size:11.5px"></div>
        </div>
        <div>
          <label class="lbl">Các cặp (owner → attacker) sẽ chạy</label>
          <div id="pairs-box"></div>
          <div class="row" style="margin-top:6px">
            <button class="sm" onclick="addPair()">+ Thêm cặp acc</button>
            <span class="muted" style="font-size:11.5px">Mỗi cặp chạy đủ 3 nhánh + đối chứng qua gatekeeper</span>
          </div>
        </div>
      </div>
    </div>

    <div class="card">
      <h3><b>Cấu hình Request & Đối chứng</b></h3>
      <div class="row">
        <select id="tri-method" class="w-auto">
          <option value="GET">GET</option>
          <option value="POST">POST</option>
          <option value="PUT">PUT</option>
        </select>
        <input id="tpl" placeholder="/identity/api/v2/vehicle/{ID}/location — dùng {ID} cho chỗ chứa id" autocomplete="off" style="flex:2">
        <input id="vid" placeholder="id đối tượng nạn nhân" autocomplete="off" style="max-width:260px">
      </div>
      <div class="grid2" style="margin-top:8px">
        <div>
          <label class="lbl">Request Body (cho POST / PUT hoặc body tuỳ chọn)</label>
          <textarea id="tri-body" placeholder='{"example": "value"}'></textarea>
        </div>
        <div>
          <label class="lbl">Header phụ (mỗi dòng dạng Header: Value)</label>
          <textarea id="tri-headers" placeholder="X-Requested-With: XMLHttpRequest&#10;Content-Type: application/json"></textarea>
        </div>
      </div>
      <div class="row" style="margin-top:8px">
        <span class="muted" style="font-size:12px">đối chứng dùng:</span>
        <select id="ck" class="w-auto">
          <option value="shape">cùng dạng (khuyến nghị)</option>
          <option value="uuid">uuid ngẫu nhiên</option>
          <option value="int">số ngẫu nhiên</option>
          <option value="none">không có (→ INCONCLUSIVE)</option>
        </select>
        <span class="muted" style="font-size:12px">so khớp body:</span>
        <select id="mm" class="w-auto">
          <option value="auto">bỏ field biến thiên (khuyến nghị)</option>
          <option value="strict">tuyệt đối từng byte</option>
          <option value="json">bỏ mọi value của key nhạy cảm (JSON)</option>
          <option value="digits">bỏ timestamp / uuid / số dài</option>
        </select>
        <div class="grow"></div>
        <button class="primary" id="run" onclick="probe()" disabled>▶ chạy tam giác</button>
        <button id="packet" onclick="seal()" disabled>đóng packet</button>
        <button id="btn-suggest-ledger" onclick="proposeToLedger()" disabled>Đề xuất sang Ledger (người duyệt)</button>
      </div>
    </div>

    <div class="board" id="board"></div>
    <div id="pair-boards"></div>
    <div class="verdict" id="verdict"><span class="muted">chưa chạy. Đăng nhập, chọn đối tượng rồi bấm “chạy tam giác”.</span></div>
  </section>

  <!-- 6. CỔNG -->
  <section class="screen" id="scr-gate">
    <div class="card">
      <h3><b>6. Cổng kiểm định Packet (Fail-Closed)</b></h3>
      <div id="gate-instruments" class="row" style="margin-bottom:10px"></div>
      <div class="row">
        <select id="gate-pkt-sel" style="max-width:420px"></select>
        <button onclick="runGateOp('seal')">packet seal</button>
        <button class="primary" onclick="runGateOp('check')">packet check</button>
        <button class="primary" onclick="runGateOp('verify')">verify-packet</button>
        <button class="danger" id="tamper" onclick="tamper()">thử sửa 1 ký tự (tamper)</button>
      </div>
      <div id="gate-summary" class="mono muted" style="font-size:12px;margin:8px 0">Chọn packet để chạy cổng kiểm định thật.</div>
      <div class="term" id="term">$ chờ lệnh cổng…</div>
    </div>
  </section>

  <!-- 7. PACKET -->
  <section class="screen" id="scr-packet">
    <div class="grid2">
      <div class="card">
        <h3><b>7. Danh sách Packet</b></h3>
        <div class="row">
          <button class="sm" onclick="loadPackets()">Làm mới danh sách</button>
        </div>
        <div class="scroll" id="pkt-list"></div>
      </div>
      <div class="card">
        <h3><b>Chi tiết & Thao tác</b></h3>
        <div id="pkt-actions" class="row"></div>
        <pre id="pkt-md" class="body" style="max-height:280px">Chọn một packet bên trái để xem evidence diff và Markdown.</pre>
      </div>
    </div>
    <div class="card">
      <h3><b>Diff Evidence: Packet vs Exchange Log</b></h3>
      <div id="pkt-diff"></div>
    </div>
  </section>

  <!-- 8. LEDGER -->
  <section class="screen" id="scr-ledger">
    <div class="grid2">
      <div class="card">
        <h3><b>8. Ghi trạng thái Ledger (Phán quyết của con người)</b></h3>
        <div class="pill warn" style="margin-bottom:8px">Luật: UI chỉ đề xuất, KHÔNG tự ghi PROVEN. Lý do bắt buộc, rỗng sẽ bị chặn.</div>
        <label class="lbl">Surface</label>
        <input id="led-surface" placeholder="vd: GET /identity/api/v2/vehicle/{ID}/location hoặc ui-xxxx">
        <div class="row" style="margin-top:6px">
          <div style="flex:1">
            <label class="lbl">Trạng thái</label>
            <select id="led-status">
              <option value="NOT_TESTED">NOT_TESTED</option>
              <option value="CLEAN">CLEAN</option>
              <option value="KILLED">KILLED</option>
              <option value="BLOCKED">BLOCKED</option>
              <option value="PROVEN">PROVEN (cần người xác nhận)</option>
              <option value="OUT_OF_SCOPE">OUT_OF_SCOPE</option>
            </select>
          </div>
          <div style="flex:1">
            <label class="lbl">Evidence (tuỳ chọn)</label>
            <input id="led-evidence" placeholder="packets/ui-xxxx.json">
          </div>
        </div>
        <label class="lbl">Lý do (BẮT BUỘC)</label>
        <textarea id="led-reason" placeholder="Ghi rõ bằng chứng, status code, control, tại sao kết luận…"></textarea>
        <div class="row" style="margin-top:8px">
          <button class="primary" onclick="saveLedgerEntry()">Lưu vào Ledger</button>
          <button onclick="reconcileLedger()">Chạy ledger reconcile</button>
        </div>
        <div id="led-msg" class="term" style="margin-top:8px;min-height:60px">$ chờ thao tác ledger…</div>
      </div>
      <div class="card">
        <h3><b>Tổng quan Coverage</b></h3>
        <div id="led-stats" class="mono" style="font-size:12px;margin-bottom:8px"></div>
        <div class="scroll" style="max-height:360px" id="led-table"></div>
      </div>
    </div>
  </section>

  <!-- 9. CẤU HÌNH -->
  <section class="screen" id="scr-config">
    <div class="card">
      <h3><b>9. Cấu hình `scope.toml`</b></h3>
      <div class="pill warn" style="margin-bottom:10px">Validate toàn bộ trước khi ghi. Form này KHÔNG bao giờ tự bật `program.authorized`.</div>
      <div class="grid2">
        <div>
          <label class="lbl">program.name</label>
          <input id="cfg-name">
          <label class="lbl">program.platform</label>
          <input id="cfg-platform">
          <label class="lbl">program.authorized (chỉ đọc)</label>
          <div id="cfg-auth-ro" class="pill">—</div>
          <label class="lbl">program.authorized_by</label>
          <input id="cfg-auth-by">
          <label class="lbl">scope.include (mỗi dòng 1 host/pattern)</label>
          <textarea id="cfg-inc"></textarea>
          <label class="lbl">scope.exclude (mỗi dòng 1 host/pattern)</label>
          <textarea id="cfg-exc"></textarea>
          <div class="row" style="margin-top:8px">
            <label class="row w-auto" style="margin:0"><input type="checkbox" id="cfg-priv"> allow_private</label>
            <label class="row w-auto" style="margin:0"><input type="checkbox" id="cfg-ips"> enforce_ips</label>
            <label class="row w-auto" style="margin:0"><input type="checkbox" id="cfg-tls"> verify_tls</label>
          </div>
        </div>
        <div>
          <label class="lbl">rate_limit.requests_per_second (0.2 – 100.0)</label>
          <input id="cfg-rps" type="number" step="0.1" min="0.2" max="100">
          <label class="lbl">rate_limit.burst (tuỳ chọn, 1 – 500)</label>
          <input id="cfg-burst" type="number" step="1" min="1" max="500" placeholder="mặc định theo rps">
          <label class="lbl">identity.user_agent</label>
          <input id="cfg-ua">
          <label class="lbl">identity.headers (mỗi dòng Header: Value)</label>
          <textarea id="cfg-headers"></textarea>
          <div class="row">
            <div style="flex:1"><label class="lbl">run.timeout (0.5 – 120s)</label><input id="cfg-timeout" type="number" step="0.5"></div>
            <div style="flex:1"><label class="lbl">run.workers (1 – 128)</label><input id="cfg-workers" type="number"></div>
          </div>
          <div class="row">
            <div style="flex:1"><label class="lbl">run.max_body_bytes</label><input id="cfg-maxbody" type="number"></div>
            <div style="flex:1"><label class="lbl">run.max_probe_assets</label><input id="cfg-maxassets" type="number"></div>
          </div>
        </div>
      </div>
      <div class="row" style="margin-top:12px">
        <button class="primary" onclick="saveConfig()">Validate & Lưu scope.toml</button>
        <button onclick="loadConfigForm()">Hoàn tác từ đĩa</button>
        <div id="cfg-msg" class="mono" style="font-size:12px"></div>
      </div>
    </div>
  </section>
</main>

<div class="card kbd-help" id="kbd-help">
  <h3><b>Phím tắt điều hướng</b></h3>
  <div class="mono" style="font-size:11.5px;line-height:1.8">
    <b>1..9</b>: chuyển màn tương ứng<br>
    <b>[ / ]</b>: màn trước / màn sau<br>
    <b>?</b>: đóng/mở bảng phím tắt<br>
    <b>Esc</b>: đóng bảng phím tắt
  </div>
</div>

<footer class="bar">
  <span id="hint" class="mono muted">khởi tạo…</span>
  <div class="grow"></div>
  <span class="mono muted" id="footer-pkt">packet: —</span>
</footer>

<script>
const $ = id => document.getElementById(id);
const SCREENS = [
  {id:'scope', k:'1', label:'Scope'},
  {id:'proxy', k:'2', label:'Proxy'},
  {id:'recon', k:'3', label:'Recon'},
  {id:'queue', k:'4', label:'Hàng đợi'},
  {id:'triangle', k:'5', label:'Tam giác'},
  {id:'gate', k:'6', label:'Cổng'},
  {id:'packet', k:'7', label:'Packet'},
  {id:'ledger', k:'8', label:'Ledger'},
  {id:'config', k:'9', label:'Cấu hình'},
];
const STAGES = ['passive','resolve','probe','urls','js','chain','scan','persist'];

let activeTab = 'scope';
let state = {};
let victim = null;
let lastProbe = null;
let pairs = [{owner:'owner', attacker:'attacker'}];
let pxCurrentPage = 1;
let reportRows = [];
let queueData = {items:[], counts:{}};
let qFilter = '';
let selectedPacketId = '';
let _last = {};

function esc(s){
  return String(s??'').replace(/[&<>"]/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
}
function setHTML(id, html){
  const el = $(id); if(!el || _last[id]===html) return false;
  _last[id]=html; el.innerHTML=html; return true;
}
function setText(id, text){
  const el = $(id); if(!el || _last[id]===text) return false;
  _last[id]=text; el.textContent=text; return true;
}

async function api(path, body, method){
  const opts = {method: method || (body!==undefined ? 'POST' : 'GET'), headers:{}};
  if(body!==undefined){
    opts.headers['Content-Type']='application/json';
    opts.body=JSON.stringify(body);
  }
  const r = await fetch(path, opts);
  const j = await r.json().catch(()=>({error:'JSON phản hồi không hợp lệ'}));
  if(!r.ok) throw new Error(j.error || ('HTTP '+r.status));
  return j;
}

function go(tabId){
  if(!SCREENS.some(s=>s.id===tabId)) return;
  activeTab = tabId;
  document.querySelectorAll('.screen').forEach(el=>el.classList.toggle('active', el.id==='scr-'+tabId));
  renderNav();
  if(tabId==='scope') loadScope().catch(()=>{});
  if(tabId==='proxy') loadProxyHistory(pxCurrentPage).catch(()=>{});
  if(tabId==='recon') { refreshReports().catch(()=>{}); pollRecon().catch(()=>{}); }
  if(tabId==='queue') loadQueue().catch(()=>{});
  if(tabId==='gate') refreshPacketSelectors().catch(()=>{});
  if(tabId==='packet') loadPackets().catch(()=>{});
  if(tabId==='ledger') loadLedger().catch(()=>{});
  if(tabId==='config') loadConfigForm().catch(()=>{});
}

function toggleKbd(){ $('kbd-help').classList.toggle('show'); }

document.addEventListener('keydown', e=>{
  const tag = (document.activeElement?.tagName||'').toUpperCase();
  if(['INPUT','TEXTAREA','SELECT'].includes(tag)) return;
  if(e.key>='1' && e.key<='9'){ const s=SCREENS[Number(e.key)-1]; if(s){ e.preventDefault(); go(s.id); } }
  else if(e.key==='['){ const i=SCREENS.findIndex(s=>s.id===activeTab); go(SCREENS[(i-1+SCREENS.length)%SCREENS.length].id); }
  else if(e.key===']'){ const i=SCREENS.findIndex(s=>s.id===activeTab); go(SCREENS[(i+1)%SCREENS.length].id); }
  else if(e.key==='?'){ e.preventDefault(); toggleKbd(); }
  else if(e.key==='Escape'){ $('kbd-help').classList.remove('show'); }
});

function renderNav(){
  const auth = !!state.authorized;
  const px = !!state.proxy_up;
  const dotFor = id => {
    if(id==='scope') return auth && (state.include||[]).length ? 'ok' : 'bad';
    if(id==='proxy') return px ? 'ok' : 'bad';
    if(id==='recon') return state.recon?.status==='done' ? 'ok' : (state.recon?.status==='running' ? 'warn' : '');
    if(id==='queue') return (state.queue_total||0)>0 ? 'ok' : '';
    if(id==='triangle') return lastProbe?.verdict==='CONFIRMED' ? 'ok' : (lastProbe ? 'warn' : '');
    if(id==='gate') return state.last_gate_ok ? 'ok' : (state.current_packet ? 'warn' : '');
    if(id==='packet') return (state.packet_count||0)>0 ? 'ok' : '';
    if(id==='ledger') return (state.ledger_worked||0)>0 ? 'ok' : '';
    return '';
  };
  const html = SCREENS.map(s=>`<button class="tab ${activeTab===s.id?'active':''}" onclick="go('${s.id}')">
    <span class="dot ${dotFor(s.id)}"></span>
    <span>${esc(s.label)}</span>
    <span class="k">${s.k}</span></button>`).join('');
  setHTML('nav', html);
}

async function refresh(){
  state = await api('/api/state');
  setHTML('hdr-scope', state.authorized && (state.include||[]).length
    ? `<span class="oktxt">🔒 ${esc(state.program)}</span>`
    : `<span class="badtxt">⚠ CHƯA AUTHORIZE / THIẾU SCOPE</span>`);
  $('hdr-scope').className = 'pill ' + (state.authorized && (state.include||[]).length ? 'ok' : 'bad');

  setHTML('hdr-proxy', state.proxy_up
    ? `proxy UP · fwd ${state.proxy_stats?.forwarded_count??0} · blk ${state.proxy_stats?.blocked_count??0} · log ${state.exchange_count}`
    : `proxy DOWN`);
  $('hdr-proxy').className = 'pill ' + (state.proxy_up ? 'ok' : 'bad');

  const inst = state.instruments || {};
  const br = inst.browser?.ok ? 'browser:OK' : 'browser:NONE';
  const ks = inst.kestrel?.ok ? 'kestrel:OK' : 'kestrel:NONE';
  setText('hdr-inst', `${ks} · ${br}`);
  $('hdr-inst').className = 'pill ' + (inst.kestrel?.ok ? 'info' : 'warn');
  setHTML('gate-instruments', [
    ['proxy', inst.proxy],
    ['kestrel', inst.kestrel],
    ['browser (XSS)', inst.browser],
    ['oob listener', inst.oob_listener],
  ].map(([label, obj]) => {
    const ok = !!obj?.ok;
    return `<span class="pill ${ok?'ok':'warn'}">${esc(label)}: ${ok?'READY':'MISSING (INCONCLUSIVE)'}</span>`;
  }).join(''));

  const errs = [];
  if(!state.authorized) errs.push('scope.authorized = false — mọi request mạng bị KHOÁ.');
  if(!(state.include||[]).length) errs.push('scope.include rỗng — bị chặn fail-closed.');
  if(!state.proxy_up) errs.push(`Gatekeeper proxy (${state.proxy}) đang CHẾT — nút chạy bị disable, verdict chỉ là INCONCLUSIVE.`);
  const b = $('global-banner');
  if(errs.length){
    b.className = 'banner show' + (state.authorized ? ' warn' : '');
    setHTML('global-banner', '<b>CẢNH BÁO CỔNG:</b> ' + errs.map(esc).join(' | '));
  } else {
    b.className = 'banner';
  }

  setText('hint', state.proxy_up
    ? `proxy ${state.proxy} · ${state.exchange_count} exchange`
    : `proxy ${state.proxy} CHẾT — không có log thì không có bằng chứng`);
  setText('footer-pkt', state.current_packet ? 'packet: '+state.current_packet.split('/').pop() : 'packet: —');

  // Lock buttons when gates closed
  if($('btn-proxy-start')) $('btn-proxy-start').disabled = !state.authorized || state.proxy_up;
  if($('btn-proxy-stop')) $('btn-proxy-stop').disabled = !state.managed_proxy_running;
  if($('btn-recon-run')) $('btn-recon-run').disabled = !(state.authorized && state.proxy_up && state.recon?.status!=='running');

  updateAccountPanels();
  updateRunButton();
  renderNav();

  if(activeTab==='recon') pollRecon().catch(()=>{});
}

function updateAccountPanels(){
  const toks = state.tokens || {};
  for(const [slot, elId] of [['owner','wa'],['attacker','wb']]){
    const t = toks[slot];
    setHTML(elId, t
      ? `đã đăng nhập <b>${esc(t.email||slot)}</b> · id ${esc(t.user?.id ?? '?')} · token ${esc(t.token_hint)}`
      : 'chưa đăng nhập');
  }
  const allSlots = Object.keys(toks);
  const accHtml = allSlots.length
    ? allSlots.map(s=>`<span class="chip" style="margin:2px">${esc(s)} (${esc(toks[s].email||s)} · ${esc(toks[s].token_hint)})</span>`).join(' ')
    : '<span class="muted">chưa có slot nào</span>';
  setHTML('acc-list', accHtml);
  renderPairs();
  if(toks.owner && !$('va').children.length) loadVehicles().catch(()=>{});
}

function updateRunButton(){
  const toks = state.tokens || {};
  const validPairs = pairs.some(p => toks[p.owner] && toks[p.attacker]);
  const hasVid = !!($('vid').value.trim() || victim);
  $('run').disabled = !(state.authorized && state.proxy_up && validPairs && hasVid);
}

// ---------------- 1. SCOPE ----------------
async function loadScope(){
  const d = await api('/api/scope');
  setHTML('scope-meta', `
    <div><b>program</b>: ${esc(d.program.name)} (${esc(d.program.platform)})</div>
    <div><b>authorized</b>: <span class="${d.program.authorized?'oktxt':'badtxt'}">${d.program.authorized}</span> · by: ${esc(d.program.authorized_by||'—')}</div>
    <div><b>scope_hash</b>: <code>${esc(d.scope_hash)}</code></div>
    <div><b>allow_private</b>: ${d.scope.allow_private} · <b>enforce_ips</b>: ${d.scope.enforce_ips}</div>
    <div><b>file</b>: <code>${esc(d.source_path)}</code></div>
  `);
  const renderPats = list => list.length
    ? `<table class="tbl"><thead><tr><th>Raw</th><th>Kind</th><th>Value</th></tr></thead><tbody>`+
      list.map(p=>`<tr><td class="mono">${esc(p.raw)}</td><td>${esc(p.kind)}</td><td class="mono">${esc(p.value)}</td></tr>`).join('')+
      `</tbody></table>`
    : '<span class="muted">trống</span>';
  setHTML('scope-inc', renderPats(d.include_detail||[]));
  setHTML('scope-exc', renderPats(d.exclude_detail||[]));
  if(d.synced_files) renderSyncFiles(d.synced_files);
}

async function checkScopeHost(){
  const host = $('scope-test-host').value.trim();
  try{
    const r = await api('/api/scope/check', {host});
    setHTML('scope-test-out', `<div class="${r.allowed?'p':'f'}">${esc(r.output)}\n[exit ${r.exit_code}]</div>`);
  }catch(e){ setText('scope-test-out', 'lỗi: '+e.message); }
}

async function runScopeSync(){
  try{
    const r = await api('/api/scope/sync', {});
    renderSyncFiles(r.files);
  }catch(e){ setHTML('scope-sync-files', `<div style="padding:10px" class="badtxt">lỗi: ${esc(e.message)}</div>`); }
}

function renderSyncFiles(files){
  const html = `<table class="tbl"><thead><tr><th>Tool</th><th>File sinh ra</th><th>Trạng thái</th><th>Bytes</th></tr></thead><tbody>` +
    (files||[]).map(f=>`<tr><td><b>${esc(f.name)}</b></td><td class="mono">${esc(f.path)}</td>
      <td>${f.exists?'<span class="oktxt">có sẵn</span>':'<span class="muted">chưa sinh</span>'}</td>
      <td class="num">${f.size||0}</td></tr>`).join('') + `</tbody></table>`;
  setHTML('scope-sync-files', html);
}

// ---------------- 2. PROXY ----------------
async function proxyControl(action){
  try{
    await api('/api/proxy/'+action, {});
    await refresh();
    await loadProxyHistory(1);
  }catch(e){ setText('hint', 'lỗi proxy: '+e.message); }
}

async function loadProxyHistory(page){
  if(page) pxCurrentPage = Math.max(1, page);
  const q = $('px-q').value.trim();
  const limit = Number($('px-limit').value||20);
  const d = await api(`/api/proxy/history?q=${encodeURIComponent(q)}&page=${pxCurrentPage}&limit=${limit}`);
  setHTML('proxy-summary',
    `URL: <code>${esc(state.proxy||'')}</code> · Trạng thái: <b class="${d.proxy_up?'oktxt':'badtxt'}">${d.proxy_up?'UP':'DOWN'}</b>` +
    ` (${d.source==='gatekeeper'?'live gatekeeper':'offline log'}) · Chuyển tiếp: <b>${d.forwarded_count??'—'}</b> · Bị chặn (451): <b>${d.blocked_count??'—'}</b> · Tổng log: <b>${d.total}</b>`
  );
  const totalPages = Math.max(1, Math.ceil((d.total||0)/limit));
  setText('px-page-info', `trang ${pxCurrentPage} / ${totalPages} (${d.total} mục)`);
  $('px-prev').disabled = pxCurrentPage <= 1;
  $('px-next').disabled = pxCurrentPage >= totalPages;
  const html = (d.items||[]).length
    ? `<table class="tbl"><thead><tr><th>Status</th><th>Method</th><th>URL</th><th>Exchange ID</th><th>Time</th></tr></thead><tbody>`+
      d.items.map((r,i)=>`<tr style="cursor:pointer" onclick="showPxDetail(${i})">
        <td class="mono ${String(r.status).startsWith('2')?'oktxt':(r.status>=400?'warntxt':'')}">${r.status}</td>
        <td class="mono">${esc(r.method)}</td>
        <td class="mono" style="word-break:break-all">${esc(r.url)}</td>
        <td class="mono">${esc(r.id)}</td>
        <td class="mono muted">${esc(r.timestamp||'')}</td></tr>`).join('')+`</tbody></table>`
    : '<div style="padding:12px" class="muted">không có exchange phù hợp</div>';
  window._pxItems = d.items || [];
  setHTML('px-table', html);
}
function pxPage(delta){ loadProxyHistory(pxCurrentPage + delta).catch(()=>{}); }
function showPxDetail(idx){
  const r = (window._pxItems||[])[idx]; if(!r) return;
  setHTML('px-detail', `<div class="grid2">
    <div><label class="lbl">Request Headers (redacted)</label><pre class="body">${esc(JSON.stringify(r.request_headers||{},null,2))}</pre></div>
    <div><label class="lbl">Response Body (redacted)</label><pre class="body">${esc(r.response_body||'')}</pre></div>
  </div>`);
}

// ---------------- 3. RECON ----------------
function initStages(){
  setHTML('recon-stages-box', STAGES.map(s=>`<label class="row w-auto" style="margin:0;cursor:pointer">
    <input type="checkbox" class="rec-st" value="${s}" checked> <span class="mono">${s}</span></label>`).join(''));
}

async function runRecon(){
  const stages = [...document.querySelectorAll('.rec-st:checked')].map(el=>el.value);
  const passive_only = $('recon-passive-only').checked;
  try{
    await api('/api/recon/run', {stages, passive_only});
    await pollRecon();
  }catch(e){ setHTML('recon-progress', `<span class="badtxt">lỗi: ${esc(e.message)}</span>`); }
}

async function pollRecon(){
  const r = await api('/api/recon/status');
  const stHtml = `<div class="mono" style="font-size:12px">Trạng thái: <b>${esc(r.status)}</b> ${r.error?`<span class="badtxt">${esc(r.error)}</span>`:''}</div>`+
    `<table class="tbl"><thead><tr><th>Stage</th><th>State</th><th>Items</th><th>Seconds</th><th>Note</th></tr></thead><tbody>`+
    Object.entries(r.stages||{}).map(([k,v])=>`<tr><td class="mono">${esc(k)}</td><td>${esc(v.state|| (v.ok?'done':'error'))}</td>
      <td class="num">${v.count??0}</td><td class="num">${v.elapsed??0}</td><td class="muted">${esc(v.note||'')}</td></tr>`).join('')+
    `</tbody></table>`+
    (r.logs?.length ? `<pre class="body" style="margin-top:6px">${esc(r.logs.slice(-15).join('\n'))}</pre>` : '');
  setHTML('recon-progress', stHtml);
  if(r.status==='done' && r.report_jsonl){ refreshReports().catch(()=>{}); }
}

async function refreshReports(){
  const d = await api('/api/recon/reports');
  const sel = $('recon-report-sel');
  const cur = sel.value;
  const opts = (d.reports||[]).map(p=>`<option value="${esc(p)}">${esc(p.split('/').pop())}</option>`).join('') || '<option value="">(chưa có report-*.jsonl)</option>';
  if(_last['recon-report-sel'] !== opts){ _last['recon-report-sel']=opts; sel.innerHTML=opts; if(cur) sel.value=cur; }
  await loadReportPreview();
  if(d.ranking) renderReconRanking(d.ranking);
}

async function loadReportPreview(){
  const path = $('recon-report-sel').value;
  if(!path){ setHTML('rep-table','<div style="padding:10px" class="muted">chưa có report</div>'); return; }
  const d = await api('/api/recon/report?path='+encodeURIComponent(path));
  reportRows = d.rows || [];
  renderReportRows();
}

function renderReportRows(){
  const t = $('rep-type').value;
  const q = $('rep-search').value.trim().toLowerCase();
  const rows = reportRows.filter(r=>(!t || r.type===t) && (!q || JSON.stringify(r).toLowerCase().includes(q))).slice(0,200);
  const html = rows.length
    ? `<table class="tbl"><thead><tr><th>Type</th><th>Host / URL</th><th>Status / Severity</th><th>Detail</th></tr></thead><tbody>`+
      rows.map(r=>`<tr><td class="mono">${esc(r.type||'')}</td>
        <td class="mono" style="word-break:break-all">${esc(r.url||r.matched_at||r.host||'')}</td>
        <td class="mono">${esc(r.status??r.severity??'')}</td>
        <td class="muted">${esc(r.title||r.name||r.source||r.kind||'')}</td></tr>`).join('')+`</tbody></table>`
    : '<div style="padding:10px" class="muted">report rỗng hoặc không khớp bộ lọc</div>';
  setHTML('rep-table', html);
}

async function runBridge(){
  const report = $('recon-report-sel').value;
  const target = $('recon-target-lbl').value.trim();
  try{
    const r = await api('/api/recon/bridge', {report, target});
    setHTML('bridge-out', `<span class="p">Đã sinh ${r.count} surface ->\n${esc(r.coverage_path)}\n${esc(r.ranking_path)}</span>`);
    renderReconRanking(r.ranked||[]);
    await refresh();
  }catch(e){ setText('bridge-out', 'lỗi: '+e.message); }
}

function renderReconRanking(list){
  const html = (list||[]).length
    ? `<table class="tbl"><thead><tr><th>Điểm</th><th>Method</th><th>URL</th><th>Skill</th><th>Lý do xếp hạng</th></tr></thead><tbody>`+
      list.map(r=>`<tr><td class="num"><b>${r.score}</b></td><td class="mono">${esc(r.method)}</td>
        <td class="mono" style="word-break:break-all">${esc(r.url)}</td>
        <td class="mono">${esc(r.skill)}</td>
        <td class="muted">${esc((r.reasons||[]).join(' · '))}</td></tr>`).join('')+`</tbody></table>`
    : '<div style="padding:10px" class="muted">chưa có priority-ranking.json</div>';
  setHTML('recon-ranking', html);
}

// ---------------- 4. QUEUE ----------------
async function loadQueue(){
  queueData = await api('/api/queue');
  renderQueue();
}
function setQStatus(st){
  qFilter = st;
  document.querySelectorAll('#q-filters button').forEach(b=>b.classList.toggle('active', b.dataset.st===st));
  renderQueue();
}
function renderQueue(){
  const q = $('q-search').value.trim().toLowerCase();
  const c = queueData.counts || {};
  setText('q-counts', `Tổng ${queueData.total||0} · NOT_TESTED ${c.NOT_TESTED||0} · CLEAN ${c.CLEAN||0} · KILLED ${c.KILLED||0} · BLOCKED ${c.BLOCKED||0} · PROVEN ${c.PROVEN||0}`);
  const rows = (queueData.items||[]).filter(r=>(!qFilter || r.status===qFilter) && (!q || JSON.stringify(r).toLowerCase().includes(q)));
  const badge = st => `<span class="pill ${st==='PROVEN'?'ok':(st==='KILLED'?'bad':(st==='BLOCKED'?'warn':''))}">${esc(st)}</span>`;
  const html = rows.length
    ? `<table class="tbl"><thead><tr><th>Điểm</th><th>Trạng thái</th><th>Method</th><th>Surface / URL</th><th>Skill</th><th>Lý do</th><th></th></tr></thead><tbody>`+
      rows.map((r,idx)=>`<tr><td class="num"><b>${r.score}</b></td><td>${badge(r.status)}</td>
        <td class="mono">${esc(r.method)}</td>
        <td class="mono" style="word-break:break-all">${esc(r.url||r.surface)}</td>
        <td class="mono">${esc(r.skill||'—')}</td>
        <td class="muted">${esc(r.ledger_reason || (r.reasons||[]).join(', '))}</td>
        <td><button class="sm primary" onclick="openInTriangle(${idx})">Mở Tam giác</button></td></tr>`).join('')+`</tbody></table>`
    : '<div style="padding:12px" class="muted">hàng đợi trống — chạy recon-to-kestrel hoặc kiểm tra coverage.json</div>';
  window._qShown = rows;
  setHTML('q-table', html);
}
function openInTriangle(idx){
  const r = (window._qShown||[])[idx]; if(!r) return;
  let path = r.surface || '/';
  if(r.url){
    try{ path = new URL(r.url).pathname + new URL(r.url).search; }catch(_){}
  }
  if(!path.includes('{ID}')){
    path = path.replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/i, '/{ID}')
               .replace(/\/\d+(?=\/|$)/, '/{ID}');
  }
  $('tpl').value = path;
  if(['GET','POST','PUT'].includes(r.method)) $('tri-method').value = r.method;
  go('triangle');
  $('tpl').focus();
}

// ---------------- 5. TRIANGLE ----------------
async function login(slot){
  const em = $(slot==='owner'?'ea':'eb').value.trim(), pw = $(slot==='owner'?'pa':'pb').value;
  try{
    await api('/api/login', {slot, email:em, password:pw});
    if(slot==='owner') await loadVehicles();
    await refresh();
  }catch(e){ setText('hint', 'lỗi đăng nhập: '+e.message); }
}

async function addExtraAccount(){
  const slot = $('acc-slot').value.trim();
  const email = $('acc-email').value.trim();
  const token = $('acc-token').value.trim();
  try{
    await api('/api/accounts/add', {slot, email, token});
    $('acc-token').value = '';
    await refresh();
  }catch(e){ setText('hint', 'lỗi lưu slot: '+e.message); }
}

function renderPairs(){
  const slots = Object.keys(state.tokens||{});
  const opts = (slots.length?slots:['owner','attacker']);
  const html = pairs.map((p,i)=>{
    const mkOpts = cur => opts.map(s=>`<option value="${esc(s)}" ${s===cur?'selected':''}>${esc(s)}</option>`).join('');
    return `<div class="row">
      <span class="mono muted">#${i+1}</span>
      <select class="w-auto" onchange="pairs[${i}].owner=this.value;updateRunButton()">${mkOpts(p.owner)}</select>
      <span class="muted">→</span>
      <select class="w-auto" onchange="pairs[${i}].attacker=this.value;updateRunButton()">${mkOpts(p.attacker)}</select>
      ${pairs.length>1?`<button class="sm danger" onclick="pairs.splice(${i},1);renderPairs();updateRunButton()">✕</button>`:''}
    </div>`;
  }).join('');
  setHTML('pairs-box', html);
}
function addPair(){
  const slots = Object.keys(state.tokens||{});
  pairs.push({owner: slots[0]||'owner', attacker: slots[slots.length-1]||'attacker'});
  renderPairs(); updateRunButton();
}

async function loadVehicles(){
  const v = await api('/api/vehicles', {slot:'owner'});
  const html = v.vehicles.length ? v.vehicles.map(x=>
      `<li onclick="pick(this,'${esc(x.uuid)}')"><span>${esc(x.uuid)}</span>
       <span class="muted">${esc(x.vin||'')}</span></li>`).join('')
    : `<li class="muted">không có xe — dùng endpoint khác hoặc gán bằng SQL</li>`;
  if(setHTML('va', html) && v.vehicles.length===1 && !victim) $('va').firstChild.click();
}
function pick(li, uuid){
  [...$('va').children].forEach(c=>c.classList.remove('sel'));
  li.classList.add('sel'); victim = uuid;
  $('tpl').value = '/identity/api/v2/vehicle/{ID}/location';
  $('vid').value = uuid;
  updateRunButton();
}

function armCard(key, title, sub, res, tone){
  if(!res) return `<div class="arm"><div class="k">${title}</div><div class="v">${sub}</div><div class="muted" style="font-size:12px">chưa chạy</div></div>`;
  return `<div class="arm ${tone||''}"><div class="k">${title}</div><div class="v">${sub}</div>
    <div class="status">${res.status}</div>
    ${res.exchange_id?`<span class="chip">${esc(res.exchange_id)}</span>`:'<span class="badtxt" style="font-size:11px">KHÔNG có exchange id</span>'}
    <pre class="body" style="max-height:130px;margin-top:6px">${esc(res.excerpt||'— trống —')}</pre></div>`;
}

function renderBoard(v){
  lastProbe = v;
  const rows = v.rows||{};
  const ctrlTight = rows.control && rows.control.status!==200;
  setHTML('board',
    armCard('owner','owner · nạn nhân','người sở hữu hợp pháp', rows.owner, rows.owner?.status===200?'pass':'fail')
  + armCard('a1','attacker · lần 1','tài khoản khác đọc đối tượng', rows.a1, rows.a1?.status===200?'pass':'fail')
  + armCard('a2','attacker · lần 2 (replay)','phải ổn định 2/2', rows.a2, rows.a2?.status===200?'pass':'fail')
  + armCard('control','đối chứng · ID giả','200 y hệt = endpoint lỏng', rows.control, ctrlTight?'ctrl':'fail'));

  const extraPairs = (v.pair_results||[]).slice(1);
  setHTML('pair-boards', extraPairs.map((pr, idx)=>`
    <div class="card" style="margin-top:8px">
      <h3>Cặp #${idx+2}: <b>${esc(pr.owner_slot)} → ${esc(pr.attacker_slot)}</b> · <span class="mono">${esc(pr.verdict_obj.verdict)}</span></h3>
      <div class="board">
        ${armCard('owner','owner ('+esc(pr.owner_slot)+')','', pr.rows.owner, pr.rows.owner?.status===200?'pass':'fail')}
        ${armCard('a1','attacker #1 ('+esc(pr.attacker_slot)+')','', pr.rows.a1, pr.rows.a1?.status===200?'pass':'fail')}
        ${armCard('a2','attacker #2 (replay)','', pr.rows.a2, pr.rows.a2?.status===200?'pass':'fail')}
        ${armCard('control','đối chứng','', pr.rows.control, pr.rows.control?.status!==200?'ctrl':'fail')}
      </div>
    </div>`).join(''));

  $('verdict').className = 'verdict ' + v.verdict;
  setHTML('verdict', `<h2>${esc(v.verdict)}</h2>` +
    (v.checks||[]).map(c=>`<div class="chk ${c.ok?'y':'n'}"><i>${c.ok?'✓':'✕'}</i>${esc(c.name)} — ${esc(c.detail)}</div>`).join('') +
    (v.verdict==='INCONCLUSIVE' ? `<div class="muted" style="margin-top:8px;font-size:12px">vướng: ${esc((v.why||[]).join('; ')||'thiếu điều kiện')}. Không được coi là PASS.</div>` : ''));

  $('packet').disabled = false;
  $('btn-suggest-ledger').disabled = false;
  renderNav();
}

async function probe(){
  const payload = {
    victim: $('vid').value.trim() || victim,
    template: $('tpl').value.trim(),
    control: $('ck').value,
    match: $('mm').value,
    method: $('tri-method').value,
    body: $('tri-body').value,
    headers: $('tri-headers').value,
    pairs: pairs,
  };
  setText('hint', 'đang chạy tam giác qua gatekeeper…');
  try{
    const v = await api('/api/probe', payload);
    renderBoard(v);
    await refresh();
    setText('hint', v.verdict==='CONFIRMED' ? 'tam giác CONFIRMED — đóng packet để lấy bằng chứng bất biến' : 'INCONCLUSIVE — kiểm tra lý do');
  }catch(e){ setText('hint', 'lỗi: '+e.message); }
}

async function seal(){
  try{
    const r = await api('/api/packet', {title: ''});
    await refresh();
    await refreshPacketSelectors();
    if(r.packet_id) $('gate-pkt-sel').value = r.packet_id;
    setHTML('term', (r.log||[]).map(l=>`<div class="${l.code==='0'?'p':'f'}">$ ${esc(l.argv)}\n${esc(l.output)}\n[exit ${esc(l.code)}]</div>`).join(''));
    go('gate');
  }catch(e){ setText('hint', 'lỗi đóng packet: '+e.message); }
}

function proposeToLedger(){
  const tpl = $('tpl').value.trim() || '/';
  const method = $('tri-method').value || 'GET';
  $('led-surface').value = `${method} ${tpl}`;
  const suggested = lastProbe?.verdict==='CONFIRMED' ? 'PROVEN' : 'NOT_TESTED';
  $('led-status').value = suggested;
  $('led-evidence').value = state.current_packet || '';
  $('led-reason').value = lastProbe?.verdict==='CONFIRMED'
    ? `Đề xuất từ Tam giác (${method} ${tpl}): hãy kiểm tra lại diff & điền xác nhận của bạn.`
    : '';
  go('ledger');
  $('led-reason').focus();
}

// ---------------- 6. GATE ----------------
async function refreshPacketSelectors(){
  const d = await api('/api/packets');
  const sel = $('gate-pkt-sel');
  const opts = (d.packets||[]).map(p=>`<option value="${esc(p.id)}">${esc(p.id)} (${esc(p.verdict)}) — ${esc(p.title)}</option>`).join('')
    || '<option value="">(chưa có packet)</option>';
  if(_last['gate-pkt-sel']!==opts){
    _last['gate-pkt-sel']=opts; sel.innerHTML=opts;
    if(state.current_packet){
      const curId = state.current_packet.split('/').pop().replace(/\.json$/,'');
      if((d.packets||[]).some(p=>p.id===curId)) sel.value = curId;
    }
  }
}

async function runGateOp(op){
  const packet_id = $('gate-pkt-sel').value;
  try{
    const r = await api('/api/gate/'+op, {packet_id});
    const cls = r.exit_code===0 ? 'p' : 'f';
    const out = [r.stdout, r.stderr ? '[STDERR]\n'+r.stderr : ''].filter(Boolean).join('\n');
    setHTML('term', `<div class="${cls}">$ ${esc(r.cmd)}\n${esc(out)}\n[exit ${r.exit_code}]</div>`);
    setText('gate-summary', `Lệnh: ${r.cmd} · exit=${r.exit_code} · ${r.ok?'PASS':'FAIL'}`);
    await refresh();
  }catch(e){ setText('term', 'lỗi: '+e.message); }
}

async function tamper(){
  const packet_id = $('gate-pkt-sel').value;
  try{
    const r = await api('/api/tamper', {packet_id});
    const cls = r.pass ? 'f' : 'p';
    const lines = [
      `$ tamper 1 ký tự (bản sao tạm, không hỏng file gốc)`,
      `before: ${r.before}`,
      `after : ${r.after}`,
      `verify-packet exit=${r.verify_exit_code}: ${r.verify_stderr || r.output}`,
      r.check_exit_code!==undefined ? `kestrel packet check exit=${r.check_exit_code}: ${r.check_stderr || r.check_stdout}` : '',
      r.pass ? '[CẢNH BÁO: VẪN PASS — HỞ!]' : '[ĐỎ — ĐÚNG FAIL-CLOSED]'
    ].filter(Boolean).join('\n');
    setHTML('term', `<div class="${cls}">${esc(lines)}</div>`);
  }catch(e){ setText('term', 'lỗi: '+e.message); }
}

// ---------------- 7. PACKET ----------------
async function loadPackets(){
  const d = await api('/api/packets');
  const html = (d.packets||[]).length
    ? `<table class="tbl"><thead><tr><th>ID</th><th>Verdict</th><th>Title</th><th>SHA256</th></tr></thead><tbody>`+
      d.packets.map(p=>`<tr style="cursor:pointer" onclick="openPacket('${esc(p.id)}')">
        <td class="mono">${esc(p.id)}</td>
        <td><span class="pill ${p.verdict==='CONFIRMED'?'ok':'warn'}">${esc(p.verdict)}</span></td>
        <td>${esc(p.title)}</td>
        <td class="mono muted">${esc((p.packet_sha256||'').slice(0,12))}</td></tr>`).join('')+`</tbody></table>`
    : '<div style="padding:12px" class="muted">chưa có packet nào</div>';
  setHTML('pkt-list', html);
  if(!selectedPacketId && d.packets?.length) openPacket(d.packets[0].id).catch(()=>{});
}

async function openPacket(id){
  selectedPacketId = id;
  const d = await api('/api/packets/'+encodeURIComponent(id));
  setHTML('pkt-actions', `
    <a class="pill info" href="/api/packets/${encodeURIComponent(id)}/download" download="${esc(id)}.json">⬇ Tải JSON</a>
    <button class="sm primary" onclick="copyMd()">📋 Copy Markdown báo cáo</button>
    <span class="mono muted" style="font-size:11.5px">sha256: ${esc((d.packet.packet_sha256||'').slice(0,16)||'unsealed')}</span>
  `);
  setText('pkt-md', d.markdown);
  const diffHtml = (d.diffs||[]).map(x=>`
    <div class="card" style="margin-bottom:10px">
      <div class="row">
        <b class="mono">${esc(x.role)} · ${esc(x.method)} ${esc(x.url)}</b>
        <span class="pill ${x.found?'ok':'bad'}">${x.found?'Exchange Found':'NOT IN LOG'}</span>
        <span class="pill ${x.excerpt_match?'ok':'bad'}">Excerpt: ${x.excerpt_match?'MATCH':'MISMATCH'}</span>
        <span class="pill ${x.sha256_match?'ok':'bad'}">SHA256: ${x.sha256_match?'MATCH':'MISMATCH'}</span>
      </div>
      <div class="grid2">
        <div><label class="lbl">Packet response_excerpt</label><pre class="body">${esc(x.packet_excerpt)}</pre></div>
        <div><label class="lbl">Exchange log (${esc(x.http_exchange_id)}) body (redacted)</label><pre class="body">${esc(x.recorded_excerpt)}</pre></div>
      </div>
    </div>`).join('') || '<div class="muted">không có evidence.requests</div>';
  setHTML('pkt-diff', diffHtml);
}
function copyMd(){ navigator.clipboard?.writeText($('pkt-md').textContent||''); setText('hint','đã copy Markdown báo cáo'); }

// ---------------- 8. LEDGER ----------------
async function loadLedger(){
  const d = await api('/api/ledger');
  if(!d.configured){
    setHTML('led-stats','<span class="warntxt">Chưa truyền --ledger khi khởi động UI</span>');
    setHTML('led-table',''); return;
  }
  const c = d.counts || {};
  setHTML('led-stats', `Target: <b>${esc(d.target||'—')}</b> · Worked: <b>${d.worked||0}</b> · ` +
    Object.entries(c).map(([k,v])=>`${k}:${v}`).join(' · '));
  const html = (d.entries||[]).length
    ? `<table class="tbl"><thead><tr><th>Surface</th><th>Status</th><th>Reason</th><th>Evidence</th></tr></thead><tbody>`+
      d.entries.map((e,i)=>`<tr style="cursor:pointer" onclick="pickLedgerRow(${i})">
        <td class="mono">${esc(e.surface)}</td>
        <td><span class="pill ${e.status==='PROVEN'?'ok':(e.status==='KILLED'?'bad':'')}">${esc(e.status)}</span></td>
        <td>${esc(e.reason)}</td>
        <td class="mono muted">${esc(e.evidence)}</td></tr>`).join('')+`</tbody></table>`
    : '<div style="padding:10px" class="muted">ledger chưa có dòng nào</div>';
  window._ledRows = d.entries||[];
  setHTML('led-table', html);
}
function pickLedgerRow(i){
  const e = (window._ledRows||[])[i]; if(!e) return;
  $('led-surface').value = e.surface||'';
  $('led-status').value = e.status||'NOT_TESTED';
  $('led-reason').value = e.reason||'';
  $('led-evidence').value = e.evidence||'';
}
async function saveLedgerEntry(){
  const surface = $('led-surface').value.trim();
  const status = $('led-status').value;
  const reason = $('led-reason').value.trim();
  const evidence = $('led-evidence').value.trim();
  if(!reason){
    setHTML('led-msg', '<span class="f">BỊ CHẶN: lý do (reason) bắt buộc phải nhập, không được để trống.</span>');
    return;
  }
  try{
    const r = await api('/api/ledger/record', {surface, status, reason, evidence});
    setHTML('led-msg', `<span class="${r.exit_code===0?'p':'f'}">${esc(r.output)}\n[exit ${r.exit_code}]</span>`);
    await loadLedger(); await refresh();
  }catch(e){ setHTML('led-msg', `<span class="f">lỗi: ${esc(e.message)}</span>`); }
}
async function reconcileLedger(){
  try{
    const r = await api('/api/ledger/reconcile', {});
    const out = [r.stdout, r.stderr].filter(Boolean).join('\n');
    setHTML('led-msg', `<span class="${r.exit_code===0?'p':'f'}">$ kestrel ledger reconcile\n${esc(out)}\n[exit ${r.exit_code}]</span>`);
  }catch(e){ setHTML('led-msg', `<span class="f">lỗi: ${esc(e.message)}</span>`); }
}

// ---------------- 9. CONFIG ----------------
async function loadConfigForm(){
  const d = await api('/api/config');
  $('cfg-name').value = d.program.name||'';
  $('cfg-platform').value = d.program.platform||'';
  $('cfg-auth-ro').textContent = d.program.authorized ? 'authorized = true (sửa tay trong scope.toml)' : 'authorized = false (khoá — form không tự bật)';
  $('cfg-auth-ro').className = 'pill ' + (d.program.authorized ? 'ok' : 'bad');
  $('cfg-auth-by').value = d.program.authorized_by||'';
  $('cfg-inc').value = (d.scope.include||[]).join('\n');
  $('cfg-exc').value = (d.scope.exclude||[]).join('\n');
  $('cfg-priv').checked = !!d.scope.allow_private;
  $('cfg-ips').checked = !!d.scope.enforce_ips;
  $('cfg-tls').checked = !!d.run.verify_tls;
  $('cfg-rps').value = d.rate_limit.requests_per_second ?? 5;
  $('cfg-burst').value = d.rate_limit.burst ?? '';
  $('cfg-ua').value = d.identity.user_agent||'';
  $('cfg-headers').value = (d.identity.headers||[]).join('\n');
  $('cfg-timeout').value = d.run.timeout ?? 12;
  $('cfg-workers').value = d.run.workers ?? 16;
  $('cfg-maxbody').value = d.run.max_body_bytes ?? 262144;
  $('cfg-maxassets').value = d.run.max_probe_assets ?? 400;
}

async function saveConfig(){
  const payload = {
    program: {name:$('cfg-name').value, platform:$('cfg-platform').value, authorized_by:$('cfg-auth-by').value},
    scope: {include:$('cfg-inc').value, exclude:$('cfg-exc').value, allow_private:$('cfg-priv').checked, enforce_ips:$('cfg-ips').checked},
    rate_limit: {requests_per_second:$('cfg-rps').value, burst:$('cfg-burst').value || null},
    identity: {user_agent:$('cfg-ua').value, headers:$('cfg-headers').value},
    run: {timeout:$('cfg-timeout').value, workers:$('cfg-workers').value, max_body_bytes:$('cfg-maxbody').value, max_probe_assets:$('cfg-maxassets').value, verify_tls:$('cfg-tls').checked},
  };
  try{
    const r = await api('/api/config', payload);
    setHTML('cfg-msg', `<span class="oktxt">Đã validate & lưu ${esc(r.source_path)} (hash ${esc(r.scope_hash)})</span>`);
    await refresh();
    await loadScope();
  }catch(e){ setHTML('cfg-msg', `<span class="badtxt">Lỗi validate: ${esc(e.message)}</span>`); }
}

initStages();
renderNav();
refresh().then(()=>loadScope()).catch(e=>{ setText('hdr-scope', 'lỗi tải: '+e.message); });
setInterval(()=>{ if(!document.hidden) refresh().catch(()=>{}); }, 4000);
</script>
</body>
</html>
"""
