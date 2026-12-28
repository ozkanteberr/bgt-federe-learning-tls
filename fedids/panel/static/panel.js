"use strict";
const $ = id => document.getElementById(id);
const SVG = "http://www.w3.org/2000/svg";
const setStyle = (node, css) => { node.style.cssText = css; };

// Every text goes through text nodes: file names and attack names come from files we did not write.
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) k === "style" ? setStyle(node, v) : k in node ? node[k] = v : node.setAttribute(k, v);
  node.append(...children);
  return node;
}
function sv(tag, attrs = {}, text) {
  const node = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) k === "style" ? setStyle(node, v) : node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}
function icon(name) { const node = sv("svg", { "aria-hidden": "true" }); node.append(sv("use", { href: "#i-" + name })); return node; }
const num = (v, d = 4) => v.toLocaleString("tr-TR", { minimumFractionDigits: d, maximumFractionDigits: d });
const int = v => v.toLocaleString("tr-TR");
const pct = v => "%" + num(v * 100, 2);

let setup = null, last = 0, current = null, drawn = "";

async function api(path, options = {}) {
  const reply = await fetch(path, { ...options, headers: { "x-fedids-panel": "1", ...(options.headers || {}) } });
  const body = await reply.json().catch(() => ({}));
  if (!reply.ok) throw Object.assign(new Error(typeof body.detail === "string" ? body.detail : "İşlem yapılamadı"), { detail: body.detail });
  return body;
}
function banner(text) { $("banner").hidden = !text; $("bannerText").textContent = text || ""; }
async function act(path, body) {
  banner("");
  try {
    await api(path, { method: "POST", ...(body ? { body: JSON.stringify(body), headers: { "content-type": "application/json" } } : {}) });
    await poll();
  } catch (error) { banner(error.message); }
}

/* ---------- system diagram ---------- */
const NODE_TEXT = { off: "Kapalı", registered: "Kayıtlı, bağlanıyor", online: "Bağlı", offline: "Bağlantı yok", revoked: "Yetkisi iptal edildi" };
const NODE_COLOR = { off: "var(--ink-2)", registered: "var(--warn)", online: "var(--good)", offline: "var(--bad)", revoked: "var(--bad)" };
const SERVER = { off: ["Kapalı", "var(--line)"], starting: ["Açılıyor", "var(--warn)"], on: ["TLS 1.3 · yalnızca kayıtlı istemciler", "var(--good)"], rogue: ["Sertifikasını tanınmayan bir kurum imzalamış", "var(--bad)"] };
function drawSystem(s) {
  const svg = sv("svg", { viewBox: "0 0 900 320", role: "img", "aria-label": "Sunucu ve dört istemcinin durumu" });
  const training = s.training && s.training.status === "running";
  const text = (x, y, value, css = "", anchor = "middle") => svg.append(sv("text", { x, y, "text-anchor": anchor, style: css }, value));
  const box = (x, y, w, h, color) => svg.append(sv("rect", { x, y, width: w, height: h, rx: 10, style: `fill:var(--surface);stroke:${color};stroke-width:2` }));
  const strong = "fill:var(--ink);font-size:18px;font-weight:650";
  const x = i => 112 + i * 225.3;
  s.nodes.forEach((n, i) => {
    const d = `M${x(i)} 206 C${x(i)} 146 450 156 450 90`;
    svg.append(sv("path", { d, style: `fill:none;stroke:${n.status === "online" ? "var(--good)" : "var(--line)"};stroke-width:2;${n.status === "online" ? "" : "stroke-dasharray:4 6"}` }));
    if (training && n.status === "online") svg.append(sv("circle", { r: 5, class: "packet", style: `fill:var(--s1);offset-path:path("${d}");animation-delay:${i * .2}s` }));
  });
  const [serverText, serverColor] = SERVER[s.superlink];
  box(270, 6, 360, 84, serverColor);
  text(450, 41, s.superlink === "rogue" ? "Sahte sunucu" : "Sunucu", strong);
  text(450, 69, serverText);
  s.nodes.forEach((n, i) => {
    const left = x(i) - 100, bad = n.id === s.malicious && (s.attack.poison_rate > 0 || s.attack.attack_scale > 1);
    box(left, 206, 200, 108, bad ? "var(--bad)" : n.status === "off" ? "var(--line)" : NODE_COLOR[n.status]);
    text(left + 16, 236, "İstemci " + n.id, strong, "start");
    svg.append(["offline", "revoked"].includes(n.status) ? sv("path", { d: `M${left + 22} 253l6 6-6 6-6-6z`, style: "fill:var(--bad)" }) : sv("circle", { cx: left + 22, cy: 259, r: 5, style: `fill:${NODE_COLOR[n.status]}` }));
    text(left + 34, 265, NODE_TEXT[n.status] || n.status, "fill:var(--ink);font-size:16px", "start");
    if (bad) text(left + 16, 294, `Saldırgan: %${Math.round(s.attack.poison_rate * 100)}${s.attack.attack_scale > 1 ? ", ×" + s.attack.attack_scale : ""}`, "fill:var(--bad);font-weight:650", "start");
    else text(left + 16, 294, setup?.records_per_client ? `${int(setup.records_per_client)} eğitim kaydı` : "Kendi eğitim verisi", "", "start");
  });
  $("system").replaceChildren(svg);
}

/* ---------- charts ---------- */
function niceMax(v) { const p = 10 ** Math.floor(Math.log10(v || 1)); return [1, 2, 2.5, 4, 5, 8, 10].map(k => k * p).find(k => k >= v); }
function lineChart({ title, series, xs, xName, min = 0, max, digits = 2 }) {
  const W = 420, H = 236, L = 46, R = 56, T = 10, B = 40;
  const x = i => L + 8 + (xs.length < 2 ? 0 : (xs[i] - xs[0]) * (W - L - R - 8) / (xs.at(-1) - xs[0])), y = v => T + (H - T - B) * (1 - (v - min) / (max - min));
  const svg = sv("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": title });
  for (let k = 0; k <= 4; k++) {
    const v = min + (max - min) * k / 4;
    svg.append(sv("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), style: "stroke:var(--grid);stroke-width:1" }), sv("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" }, num(v, digits)));
  }
  const every = Math.ceil(xs.length / 11);
  xs.forEach((v, i) => { if (i % every === 0) svg.append(sv("text", { x: x(i), y: H - B + 18, "text-anchor": "middle" }, v)); });
  svg.append(sv("text", { x: (L + W - R) / 2, y: H - 4, "text-anchor": "middle" }, xName));
  const cross = sv("line", { y1: T, y2: H - B, style: "stroke:var(--ink-2);stroke-width:1;visibility:hidden" });
  svg.append(cross);
  series.forEach(s => {
    svg.append(sv("polyline", { points: s.values.map((v, i) => `${x(i)},${y(v)}`).join(" "), style: `fill:none;stroke:${s.color};stroke-width:2` }));
    s.values.forEach((v, i) => svg.append(sv("circle", { cx: x(i), cy: y(v), r: 4.5, style: `fill:${s.color};stroke:var(--surface);stroke-width:2` })));
  });
  if (series.length === 1) {
    const i = xs.length - 1, v = series[0].values[i];
    svg.append(sv("text", { x: x(i) + 9, y: y(v) + 4, style: "fill:var(--ink);font-weight:650" }, num(v)));
  }
  const tip = el("div", { className: "tip", hidden: true }), plot = el("div", { className: "chart" }, svg, tip);
  svg.addEventListener("pointermove", e => {
    const box = svg.getBoundingClientRect(), px = (e.clientX - box.left) * W / box.width;
    const i = xs.reduce((best, _, k) => Math.abs(x(k) - px) < Math.abs(x(best) - px) ? k : best, 0);
    cross.setAttribute("x1", x(i)); cross.setAttribute("x2", x(i)); cross.style.visibility = "visible";
    tip.replaceChildren(el("div", {}, `${xName}: ${xs[i]}`), ...series.map(s => el("div", {}, `${s.name}: ${num(s.values[i])}`)));
    tip.hidden = false;
    tip.style.left = Math.min(Math.max(x(i) * box.width / W, 70), box.width - 70) + "px";
    tip.style.top = Math.max(Math.min(...series.map(s => y(s.values[i]))) * box.height / H, 60) + "px";
  });
  svg.addEventListener("pointerleave", () => { tip.hidden = true; cross.style.visibility = "hidden"; });
  if (series.length < 2) return plot;
  return el("div", { style: "margin-top:12px" }, el("div", { className: "legend" }, ...series.map(s => el("span", {}, el("i", { style: `background:${s.color}` }), s.name))), plot);
}
function barChart({ title, rows, max }) {
  const W = 420, L = 100, R = 56, step = 58, H = rows.length * step + 12;
  const svg = sv("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": title });
  svg.append(sv("line", { x1: L, x2: L, y1: 4, y2: H - 4, style: "stroke:var(--line);stroke-width:1" }));
  rows.forEach((r, i) => {
    const w = Math.max((W - L - R) * r.value / max, 1), top = i * step + 22, q = Math.min(4, w);
    const bar = sv("path", { d: `M${L} ${top}h${w - q}q${q} 0 ${q} ${q}v${24 - 2 * q}q0 ${q} -${q} ${q}h-${w - q}z`, style: "fill:var(--s1);stroke:none" });
    bar.append(sv("title", {}, `${r.name}: ${num(r.value)}`));
    svg.append(sv("text", { x: L - 10, y: top + 17, "text-anchor": "end", style: "fill:var(--ink);font-size:14px" }, r.name), bar,
      sv("text", { x: L + w + 8, y: top + 17, style: "fill:var(--ink);font-size:14px;font-weight:650" }, num(r.value)));
  });
  return el("div", { className: "chart" }, svg);
}
function matrix(m) {
  const most = Math.max(m.tn, m.fp, m.fn, m.tp, 1);
  const cell = (v, name) => el("div", { className: "cell", style: `background:color-mix(in srgb, var(--seq-1) ${Math.round(v / most * 100)}%, var(--seq-0))` }, el("b", {}, int(v)), el("span", {}, name));
  return el("div", { className: "matrix" }, el("div"), el("div", {}, "Model: normal"), el("div", {}, "Model: saldırı"),
    el("div", {}, "Gerçek normal"), cell(m.tn, "doğru"), cell(m.fp, "yanlış alarm"), el("div", {}, "Gerçek saldırı"), cell(m.fn, "kaçırılan"), cell(m.tp, "yakalanan"));
}
const kpi = (name, value, first) => el("div", { className: "kpi" + (first ? " first" : "") }, el("span", {}, name), el("b", { className: value === "—" ? "none" : "" }, value));
function metricKpis(m) {
  const attacks = m.tp + m.fn > 0, normals = m.tn + m.fp > 0, all = m.tn + m.fp + m.fn + m.tp;
  return [kpi("F1", attacks ? num(m.f1) : "—", true), kpi("Doğruluk", pct((m.tn + m.tp) / all)), kpi("Yakalanan saldırı", attacks ? pct(m.tp / (m.tp + m.fn)) : "—"),
    kpi("Kaçırılan saldırı", int(m.fn)), kpi("Yanlış alarm", normals ? int(m.fp) : "—")];
}
function table(head, rows) {
  return el("table", {}, el("thead", {}, el("tr", {}, ...head.map(h => el("th", {}, h)))), el("tbody", {}, ...rows.map(r => el("tr", {}, ...r.map(c => el("td", {}, String(c)))))));
}

/* ---------- training ---------- */
const TRAIN_TEXT = { preparing: "Hazırlanıyor", cancelled: "Eğitim durduruldu", failed: "Eğitim tamamlanamadı" };
function drawTraining(s) {
  const t = s.training, rows = t ? t.rounds.map(r => ({ ...r, f1: r.test_f1, loss: r.test_loss })) : [], now = rows.at(-1);
  $("trainText").textContent = !t ? ({ on: "Eğitime hazır", off: "Önce soldan sistemi başlat", starting: "Sistem açılıyor", rogue: "Sahte sunucu denemesi sürüyor" })[s.superlink] : t.status === "running" ? `Tur ${now ? now.round : 0} / ${t.settings.rounds}`
    : t.status === "done" ? `${t.settings.rounds} tur bitti · ${num(t.seconds, 0)} saniye` : TRAIN_TEXT[t.status];
  $("barFill").style.width = t ? (now ? now.round / t.settings.rounds * 100 : 2) + "%" : "0";
  $("roundsCard").hidden = !now;
  if (!now) {
    $("kpis").replaceChildren(...["F1", "Doğruluk", "Yakalanan saldırı", "Kaçırılan saldırı", "Yanlış alarm"].map((name, i) => kpi(name, "—", i === 0)));
    for (const id of ["chartF1", "chartLoss", "matrix"]) $(id).replaceChildren(el("div", { className: "blank" }, t && t.status === "running" ? "İlk sonuç bekleniyor" : "Eğitim başlayınca burada çizilir"));
    return;
  }
  const xs = rows.map(r => r.round), color = "var(--s1)";
  $("kpis").replaceChildren(...metricKpis(now));
  $("chartF1").replaceChildren(lineChart({ title: "Tur başına test F1", series: [{ name: "F1", values: rows.map(r => r.f1), color }], xs, xName: "Tur", max: 1 }));
  $("chartLoss").replaceChildren(lineChart({ title: "Tur başına test kaybı", series: [{ name: "Kayıp", values: rows.map(r => r.loss), color }], xs, xName: "Tur", max: niceMax(Math.max(...rows.map(r => r.loss))) }));
  $("matrix").replaceChildren(matrix(now));
  $("roundTable").replaceChildren(table(["Tur", "F1", "Kayıp", "Yanlış alarm", "Kaçırılan"], rows.map(r => [r.round === 0 ? "0 (eğitimsiz model)" : r.round, num(r.f1), num(r.loss), int(r.fp), int(r.fn)])));
}

/* ---------- security tests ---------- */
const TESTS = {
  certificate: ["Sertifika denetimi", "Doğru sertifika kabul edilmeli; tanınmayan kurum ve yanlış ad reddedilmeli.", ["İstemci", "Sunucu sertifikası"], "1 kabul, 2 ret"],
  unregistered: ["Kayıtsız istemci", "Geçerli anahtarı olan ama kaydedilmemiş 5. istemci bağlanmayı dener.", ["Kayıtsız istemci", "Sunucu"], "Sunucu reddetti"],
  self_register: ["Kendini kaydetme", "Dışarıdaki istemci, yönetici anahtarı olmadan kendini listeye eklemeyi ve eğitimi yönetmeyi dener.", ["Kayıtsız istemci", "Yönetim kapısı"], "Sunucu reddetti"],
  wrong_key: ["Yanlış özel anahtar", "İstemci 2 gibi ayarlanmış bir istemci başka bir özel anahtarla bağlanmayı dener. Ardından istemci 2 adına sahte ve eski imzalı istekler gönderilir; ilki (valid) karşılaştırma için geçerli bir istektir.", ["Yanlış anahtarlı istemci 2", "Sunucu"], "Sunucu reddetti"],
  rogue_server: ["Sahte sunucu", "Kayıtlı istemci 1, sahte sertifikalı bir sunucuyla karşılaşır. Ardından gerçek sunucuya dönülür (yaklaşık 40 saniye).", ["Kayıtlı istemci 1", "Sahte sunucu"], "İstemci reddetti"],
  revoked: ["Yetki iptali", "Bağlı istemci 4 kayıt listesinden silinir, yeniden bağlanmayı ve yeniden kaydolmayı dener. İptal geri alınamadığı için sistem sonra temiz bir listeyle yeniden açılır (yaklaşık 30 saniye).", ["Yetkisi iptal edilen istemci 4", "Sunucu"], "Sunucu reddetti"],
};
function drawTests(s) {
  const blocked = !!s.job || s.superlink !== "on";
  $("testAll").disabled = blocked;
  $("tests").replaceChildren(...Object.entries(TESTS).map(([key, [name, text, path, verdict]]) => {
    const r = s.tests[key], running = s.job === "test:" + key;
    const badge = r ? el("span", { className: "badge " + (r.passed ? "good" : "bad") }, icon(r.passed ? "ok" : "no"), r.passed ? verdict : "Beklenmeyen sonuç")
      : el("span", { className: "badge" }, running ? "Deneniyor" : "Denenmedi");
    const card = el("article", { className: "card test w6" }, el("header", {}, el("h2", {}, name), badge), el("p", {}, text),
      el("div", { className: "path" }, el("span", {}, path[0]), el("i"), el("span", {}, path[1])));
    if (r) card.append(el("div", { className: "evidence" }, ...r.evidence.map(line => el("div", {}, line))));
    card.append(el("div", { className: "foot" }, el("button", { disabled: blocked, onclick: () => act("/api/test/" + key) }, r ? "Yeniden dene" : "Dene")));
    return card;
  }));
}

/* ---------- own CSV ---------- */
const REASONS = {
  unreadable: "Dosya CSV olarak okunamadı.", missing_columns: "Modelin beklediği bazı sütunlar dosyada yok:",
  empty_labels: "Etiket sütununda boş değerler var.", bad_labels: "Etiket sütununda 0 ve 1 dışında sayılar var.", no_rows: "Bütün özellikleri sayı olan tek bir satır bile yok.",
};
async function scoreFiles(files) {
  const list = [...files];
  for (const [i, file] of list.entries()) {
    $("fileState").textContent = `${file.name} değerlendiriliyor (${i + 1} / ${list.length})`;
    const card = el("article", { className: "card" }, el("h2", {}, file.name));
    try {
      const r = await api(`/api/evaluate?model=${encodeURIComponent($("model").value)}&name=${encodeURIComponent(file.name)}`, { method: "POST", body: file });
      card.append(el("p", { className: "hint" }, `${r.model} · ${int(r.rows)} kayıt` + (r.dropped_rows ? ` · eksik ya da sonsuz değerli ${int(r.dropped_rows)} satır atlandı` : "")));
      if (r.metrics) {
        card.append(el("div", { className: "kpis" }, ...metricKpis(r.metrics)));
        const parts = el("div", { className: "split" }, el("div", {}, el("h3", {}, "Karışıklık matrisi"), matrix(r.metrics)));
        if (r.by_type) parts.append(el("div", {}, el("h3", {}, "Türlere göre doğru tahmin (en zayıftan başlar)"), el("div", { className: "scroll short" },
          table(["Tür", "Doğru", "Toplam", "Oran"], r.by_type.map(t => [t.type, int(t.correct), int(t.total), "%" + num(t.correct / t.total * 100, 1)])))));
        card.append(parts);
      } else card.append(el("p", {}, "Dosyada etiket sütunu yok; başarı ölçülemez, yalnızca tahminler üretildi."),
        el("div", { className: "kpis" }, kpi("Saldırı tahmini", int(r.predicted_attack)), kpi("Normal tahmini", int(r.predicted_normal))));
      card.append(el("p", { style: "margin:16px 0 0" }, el("a", { href: "/api/predictions/" + encodeURIComponent(r.predictions) }, "Kayıt kayıt tahminleri indir")));
    } catch (error) {
      const d = error.detail;
      card.append(el("p", {}, el("span", { className: "badge bad" }, icon("no"), "Değerlendirilemedi")),
        el("p", { style: "margin:0" }, d && d.reason ? `${REASONS[d.reason]} ${d.details.slice(0, 12).join(", ")}${d.details.length > 12 ? " …" : ""}` : error.message));
    }
    $("fileResults").querySelector(".empty")?.remove();
    $("fileResults").prepend(card);
  }
  $("fileState").textContent = "";
}
async function loadModels() {
  const chosen = $("model").value, models = await api("/api/models");
  $("model").replaceChildren(...models.map(m => el("option", { value: m.key }, m.label)));
  if (models.some(m => m.key === chosen)) $("model").value = chosen;
}

/* ---------- reported results ---------- */
const RUNS = [["E1", "Merkezi eğitim"], ["E2/iid", "Federe, şifresiz"], ["E3/iid", "Federe, TLS"], ["E4/noniid", "Federe, dengesiz veri (Non-IID)"],
  ["E5/flip30", "%30 çevrilmiş etiket, FedAvg"], ["E5/flip60", "%60 çevrilmiş etiket, FedAvg"], ["E5/flip100", "%100 çevrilmiş etiket, FedAvg"],
  ["E6/median_flip100", "%100 çevrilmiş etiket, medyan"], ["E6/clip_flip100", "%100 çevrilmiş etiket, norm kırpma"],
  ["E7/fedavg_flip100_x4", "×4 saldırı, FedAvg"], ["E7/median_flip100_x4", "×4 saldırı, medyan"], ["E7/clip_flip100_x4", "×4 saldırı, norm kırpma"]];
function drawComparison(c) {
  if (!RUNS.every(([k]) => c[k])) return $("compareTable").replaceChildren(el("p", {}, "Sonuç özeti bulunamadı ya da eksik (results/summary_all.csv)."));
  const loss = (clean, prefix) => [clean, ...[30, 60, 100].map(r => prefix + r)].map(k => c[k].loss);
  $("compareAttack").replaceChildren(barChart({ title: "×4 saldırıda F1", max: 1, rows: [["FedAvg", "fedavg"], ["Medyan", "median"], ["Norm kırpma", "clip"]].map(([name, k]) => ({ name, value: c[`E7/${k}_flip100_x4`].f1 })) }));
  $("compareLoss").replaceChildren(lineChart({ title: "Çevrilen etiket oranına göre test kaybı", xs: [0, 30, 60, 100], xName: "Çevrilen etiket oranı (%)", min: 0.04, max: 0.052, digits: 3, series: [
    { name: "FedAvg", color: "var(--s1)", values: loss("E3/iid", "E5/flip") }, { name: "Medyan", color: "var(--s2)", values: loss("E6/median_clean", "E6/median_flip") },
    { name: "Norm kırpma", color: "var(--s3)", values: loss("E6/clip_clean", "E6/clip_flip") }] }));
  $("compareTable").replaceChildren(table(["Deney", "F1", "Doğruluk", "Yakalanan saldırı", "Yanlış alarm oranı", "Kayıp"],
    RUNS.map(([k, name]) => [name, num(c[k].f1), pct(c[k].accuracy), pct(c[k].attack_recall), pct(c[k].fpr), num(c[k].loss)])));
}

/* ---------- polling ---------- */
const JOBS = { start: "Sistem başlatılıyor", stop: "Sistem kapatılıyor", train: "Eğitim sürüyor" };
function status(text, name, tone) { $("stateText").textContent = text; $("stateIcon").setAttribute("class", tone); $("stateIcon").firstElementChild.setAttribute("href", "#i-" + name); }
function render(s) {
  if (s.job) status(JOBS[s.job] || "Güvenlik denemesi sürüyor", "wait", "warn");
  else if (s.superlink !== "on") status("Sistem kapalı", "wait", "");
  else if (s.nodes.some(n => n.status !== "online")) status("Bağlı olmayan istemci var", "no", "bad");
  else status("Sistem çalışıyor", "ok", "good");
  $("start").disabled = $("stop").disabled = !!s.job;
  $("start").textContent = s.superlink === "off" ? "Sistemi başlat" : "Baştan başlat";
  $("start").classList.toggle("primary", s.superlink === "off");
  $("train").disabled = !!s.job || s.superlink !== "on";
  $("train").hidden = s.job === "train"; $("cancel").hidden = s.job !== "train";
  if (s.error && s.error !== current?.error) banner(s.error);
  drawSystem(s); drawTests(s); drawTraining(s);
}
async function poll() {
  let s;
  try { s = await api("/api/state?after=" + last); }
  catch { status("Panel programı kapalı", "no", "bad"); last = 0; drawn = ""; return; }
  if (!setup) await init();
  if (s.log.length) {
    const box = $("log"), atEnd = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
    box.append(...s.log.filter(r => r.id > last).map(r => el("div", { className: r.kind }, `${r.time}  ${r.kind === "command" ? "$ " : ""}${r.text}`)));
    while (box.childElementCount > 800) box.firstChild.remove();
    if (atEnd) box.scrollTop = box.scrollHeight;
    last = s.log.at(-1).id;
  }
  const { log, ...rest } = s, key = JSON.stringify(rest);
  if (key === drawn) return;
  if (rest.training?.status === "done" && current?.training?.status !== "done") loadModels();
  render(rest); current = rest; drawn = key;
}
async function init() {
  setup = await api("/api/setup");
  $("rounds").value = setup.rounds; $("epochs").value = setup.local_epochs; $("seed").value = setup.seed;
  const suffix = { 30: "'u", 60: "'ı", 100: "'ü" };
  $("attack").replaceChildren(el("option", { value: "0,1" }, "Yok, dürüst davranır"),
    ...setup.flip_rates.map(r => Math.round(r * 100)).map(r => el("option", { value: `${r / 100},1` }, `Etiketlerin %${r}${suffix[r] || ""} çevrilmiş`)),
    el("option", { value: `1,${setup.scale}` }, `Hepsi çevrilmiş ve güncelleme ×${setup.scale}`));
  $("fileHelp").textContent = `Eğitilmiş model dosyayı olduğu gibi değerlendirir; yeniden eğitim yapılmaz. Dosyada ${setup.features} özellik sütunu bulunmalı, sıraları fark etmez. "label" sütunu varsa başarı da ölçülür. Birden çok dosya seçebilirsin.`;
  drawComparison(setup.comparison);
  await loadModels();
}

function showPage() {
  const pages = [...document.querySelectorAll("nav a")].map(a => a.hash.slice(1)), wanted = pages.includes(location.hash.slice(1)) ? location.hash.slice(1) : pages[0];
  pages.forEach(p => { $("p-" + p).hidden = p !== wanted; });
  document.querySelectorAll("nav a").forEach(a => a.hash === "#" + wanted ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  if (wanted === "kayit") $("log").scrollTop = $("log").scrollHeight;
  scrollTo(0, 0);
}
function setTheme(theme) { document.documentElement.dataset.theme = theme; localStorage.setItem("theme", theme); }

setTheme(localStorage.getItem("theme") || "light");
$("theme").onclick = () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
$("bannerClose").onclick = () => banner("");
$("start").onclick = () => act("/api/start");
$("stop").onclick = () => act("/api/stop");
$("cancel").onclick = () => act("/api/cancel");
$("testAll").onclick = () => act("/api/test/all");
$("onlyCommands").onchange = e => $("log").classList.toggle("only", e.target.checked);
$("train").onclick = () => {
  if (![$("rounds"), $("epochs"), $("seed")].every(input => input.reportValidity())) return;
  const [poison_rate, attack_scale] = $("attack").value.split(",").map(Number);
  act("/api/train", { rounds: +$("rounds").value, local_epochs: +$("epochs").value, aggregation: $("aggregation").value, poison_rate, attack_scale, seed: +$("seed").value });
};
$("pick").onclick = () => $("files").click();
$("files").onchange = async e => { await scoreFiles(e.target.files); e.target.value = ""; };
for (const name of ["dragenter", "dragover", "dragleave", "drop"]) $("drop").addEventListener(name, e => {
  e.preventDefault(); $("drop").classList.toggle("over", name === "dragenter" || name === "dragover");
  if (name === "drop") scoreFiles(e.dataTransfer.files);
});
addEventListener("hashchange", showPage);
showPage();
(async function loop() { await poll().catch(error => banner(error.message)); setTimeout(loop, 1000); })();
