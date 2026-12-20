"use strict";

const DEMO = {
  schema_version: 1, project: "RiskBeacon Demo", generated_at: null, comparison_enabled: false,
  coverage: {advisories: "synthetic", static_sarif: true, live_endpoints_checked: false, dependency_count: 1},
  findings: [
    {kind: "published_version_match", status: "initial", package: "urrise-demo-library", version: "1.0.0", ecosystem: "PyPI", advisory: "DEMO-ADVISORY-01", related_ids: ["DEMO-ALIAS-01"]},
    {kind: "needs_review", status: "initial", rule: "DEMO-REVIEW", source: "Demo Static Analyzer", path: "src/demo.py", line: 12},
  ],
};
const KINDS = {published_version_match: "مطابقة منشورة", needs_review: "تحتاج مراجعة"};
const STATES = {initial: "أول تقرير", new: "جديدة", updated: "محدّثة", unchanged: "بلا تغيير"};
const STEP = {
  published_version_match: "راجع النشرة الأمنية، وحدّد الإصدار المصحّح قبل التحديث.",
  needs_review: "راجع موضع التنبيه بالكود وحدد إذا كان يحتاج إصلاحاً.",
};
const $ = id => document.getElementById(id);
const number = new Intl.NumberFormat("ar-IQ");
const text = (x, max = 220) => typeof x === "string" ? x.slice(0, max) : "";
const isObject = x => x !== null && typeof x === "object" && !Array.isArray(x);
const integer = x => Number.isSafeInteger(x) && x >= 0;
const owned = (o, k) => typeof k === "string" && Object.hasOwn(o, k);
const perPage = 16;
const maxFile = 2 * 1024 * 1024;
let report, page = 0, request = 0;

const SCOPES = {loopback: "عنوان الاسترجاع المحلي", wildcard: "كل عناوين عائلة الربط", interface: "عنوان واجهة محدد"};
const POLICY = {loopback_only_binding: "ربط Loopback", no_policy: "السياسة غير مرفقة", listed: "مدرج ضمن القائمة", review: "غير مدرج، راجعه"};
function parseHost(host) {
  if (!isObject(host) || host.source !== "linux_ss" || host.internet_reachability !== "not_verified" ||
      typeof host.policy_provided !== "boolean" || !Array.isArray(host.listeners) || host.listeners.length > 5000) throw new Error("host");
  const listeners = host.listeners.map(r => {
    if (!isObject(r) || !["tcp", "udp"].includes(r.protocol) || !integer(r.port) || r.port < 1 || r.port > 65535 ||
        !owned(SCOPES, r.scope) || !owned(POLICY, r.policy_status) ||
        (r.scope === "loopback" ? r.policy_status !== "loopback_only_binding"
          : host.policy_provided ? !["listed", "review"].includes(r.policy_status) : r.policy_status !== "no_policy")) {
      throw new Error("listener");
    }
    return {protocol:r.protocol, port:r.port, scope:r.scope, state:r.policy_status};
  });
  return {listeners, policy:host.policy_provided};
}
function parseReport(raw) {
  if (!isObject(raw) || raw.schema_version !== 1 || typeof raw.project !== "string" || !raw.project.trim() ||
      !Array.isArray(raw.findings) || raw.findings.length > 5000 || !isObject(raw.coverage) ||
      typeof raw.comparison_enabled !== "boolean") throw new Error("schema");
  const c = raw.coverage;
  if (!["synthetic", "OSV"].includes(c.advisories) || !integer(c.dependency_count) ||
      typeof c.static_sarif !== "boolean" || c.live_endpoints_checked !== false) throw new Error("coverage");
  const findings = raw.findings.map(x => {
    if (!isObject(x) || !owned(KINDS, x.kind) || !owned(STATES, x.status)) throw new Error("finding");
    return {
      kind: x.kind, status: x.status, package: text(x.package), version: text(x.version),
      ecosystem: text(x.ecosystem), advisory: text(x.advisory), rule: text(x.rule),
      path: text(x.path, 400), line: integer(x.line) && x.line > 0 ? x.line : null,
      source: text(x.source), aliases: Array.isArray(x.related_ids)
        ? x.related_ids.slice(0, 20).map(x => text(x, 100)).filter(Boolean) : [],
    };
  });
  const date = typeof raw.generated_at === "string" ? new Date(raw.generated_at) : null;
  return {project: text(raw.project.trim()), date: date && Number.isFinite(date.getTime()) ? date : null,
    sample: c.advisories === "synthetic", static: c.static_sarif, dependencies: c.dependency_count,
    comparison: raw.comparison_enabled, findings, host: raw.host_evidence === undefined ? null : parseHost(raw.host_evidence)};
}
function element(tag, value, className) {
  const n = document.createElement(tag);
  if (value !== undefined) n.textContent = value;
  if (className) n.className = className;
  return n;
}
function notice(message, error = false) {
  const node = $("message");
  node.textContent = message;
  node.classList.toggle("error", error);
  node.hidden = !message;
}
function titleFor(f) {
  return (f.kind === "published_version_match" ? f.advisory || f.package : f.rule) || KINDS[f.kind];
}
function details(f) {
  $("detailTitle").firstElementChild.textContent = titleFor(f);
  $("detailType").textContent = KINDS[f.kind] + " · " + STATES[f.status];
  $("nextStep").textContent = STEP[f.kind];
  facts($("detailFacts"), f.kind === "published_version_match" ?
    [["الحزمة", f.package], ["الإصدار", f.version], ["المنظومة", f.ecosystem], ["معرّفات مرتبطة", f.aliases.join("، ")]] :
    [["محلل الكود", f.source], ["الملف", f.path], ["السطر", f.line == null ? "" : number.format(f.line)], ["القاعدة", f.rule]]);
  $("details").showModal();
}
function facts(target, values) {
  target.replaceChildren(...values.map(([key, value]) => {
    const row = element("div", undefined, "fact");
    const dd = element("dd");
    dd.append(element("bdi", value || "غير متاح"));
    row.append(element("dt", key), dd);
    return row;
  }));
}
function makeRow(f) {
  const card = element("article", undefined, "result");
  const info = element("div");
  const meta = element("div", undefined, "result-meta");
  meta.append(
    element("span", KINDS[f.kind], "chip " + (f.kind === "published_version_match" ? "purple" : "amber")),
    element("bdi", f.kind === "published_version_match" ? f.package : f.path || f.source),
    element("span", STATES[f.status])
  );
  info.append(element("bdi", titleFor(f), "result-title"), meta);
  const button = element("button", "التفاصيل", "secondary");
  button.type = "button";
  button.setAttribute("aria-label", "التفاصيل: " + titleFor(f));
  button.addEventListener("click", () => details(f));
  card.append(info, button);
  return card;
}
function renderRows(container, rows, fallback) {
  container.replaceChildren(...(rows.length ? rows.map(makeRow) : [element("p", fallback, "empty")]));
}
function filtered() {
  const query = $("search").value.trim().toLowerCase();
  const kind = $("kind").value;
  const change = $("change").value;
  return report.findings.filter(f => (kind === "all" || f.kind === kind) &&
    (change === "all" || f.status === change) &&
    (!query || [f.package, f.advisory, f.rule, f.path, f.source, ...f.aliases]
      .some(x => x.toLowerCase().includes(query))));
}
function renderFindings() {
  const rows = filtered();
  const last = Math.max(0, Math.ceil(rows.length / perPage) - 1);
  page = Math.min(last, Math.max(0, page));
  $("resultCount").textContent = number.format(rows.length) + " نتيجة";
  renderRows($("allResults"), rows.slice(page * perPage, (page + 1) * perPage), "ماكو نتائج مطابقة للبحث والفلاتر.");
  $("pager").hidden = last === 0;
  $("prevPage").disabled = page === 0;
  $("nextPage").disabled = page === last;
  $("pageLabel").textContent = number.format(page + 1) + " / " + number.format(last + 1);
}
function renderPorts(host) {
  $("hostSummary").textContent = host ? number.format(host.listeners.length) + " حالة استماع محلية · " +
    (host.policy ? "مقارنة بقائمة المنافذ المسموحة" : "بدون قائمة سماح") : "التقرير لا يحتوي على جرد منافذ محلي.";
  const limit = 30;
  const ordered = host ? [...host.listeners].sort((a,b) => Number(b.state === "review") - Number(a.state === "review")) : [];
  $("hostPorts").replaceChildren(...ordered.slice(0, limit).map(row => {
    const card = element("article", undefined, "port-card");
    card.append(element("bdi", row.protocol.toUpperCase() + " " + row.port), element("p", SCOPES[row.scope]),
      element("span", POLICY[row.state], "chip " + (row.state === "review" ? "amber" : "purple")));
    return card;
  }));
  $("hostLimit").textContent = ordered.length > limit ? "نعرض أول ٣٠ حالة؛ القائمة الكاملة في ملف التقرير." : "";
}
function updateReport(next) {
  report = next;
  const known = report.findings.filter(f => f.kind === "published_version_match").length;
  const changed = report.findings.filter(f => f.status === "new" || f.status === "updated").length;
  $("project").textContent = report.project;
  $("mode").textContent = report.sample ? (report.host ? "نشرات تجريبية + جرد مرفق" : "بيانات تجريبية") : "تقرير محلي";
  $("knownCount").textContent = number.format(known);
  $("reviewCount").textContent = number.format(report.findings.length - known);
  $("newCount").textContent = report.comparison ? number.format(changed) : "—";
  $("newHint").textContent = report.comparison ? "مقارنة بالتقرير السابق" : "لا يوجد تقرير سابق للمقارنة";
  renderRows($("preview"), report.findings.slice(0, 3), "هذا التقرير ما سجّل نتائج ضمن تغطيته.");
  facts($("sources"), [
    ["مصدر النشرات", report.sample ? "بيانات اصطناعية" : "OSV"],
    ["عدد الحزم في الجرد", number.format(report.dependencies)],
    ["التحليل الثابت", report.static ? "تقرير مستورد" : "غير مشمول"],
    ["فحص موقع حي", "ما انْفحص"],
    ["وقت التقرير", report.date ? new Intl.DateTimeFormat("ar-IQ", {dateStyle: "medium", timeStyle: "short"}).format(report.date) : "غير مسجّل"],
  ]);
  renderPorts(report.host);
  $("search").value = "";
  $("kind").value = "all";
  $("change").value = "all";
  page = 0;
  renderFindings();
}
function show(id) {
  for (const button of $("nav").querySelectorAll("button")) {
    const active = id === button.dataset.view;
    $(button.dataset.view).hidden = !active;
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  $(id).querySelector("h1").focus();
}
$("nav").addEventListener("click", event => {
  const button = event.target.closest("button[data-view]");
  if (button) show(button.dataset.view);
});
$("showAll").addEventListener("click", () => show("findings"));
for (const id of ["search", "kind", "change"]) {
  $(id).addEventListener(id === "search" ? "input" : "change", () => { page = 0; renderFindings(); });
}
$("prevPage").addEventListener("click", () => { page--; renderFindings(); if ($("prevPage").disabled) $("nextPage").focus(); });
$("nextPage").addEventListener("click", () => { page++; renderFindings(); if ($("nextPage").disabled) $("prevPage").focus(); });
$("closeDetails").addEventListener("click", () => $("details").close());
$("import").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", async event => {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  const token = ++request;
  try {
    if (file.size > maxFile) {
      notice("الملف أكبر من الحد المسموح: ٢ ميغابايت.", true);
      return;
    }
    const raw = JSON.parse(await file.text());
    const next = parseReport(raw);
    if (token !== request) return;
    updateReport(next);
    notice("تم فتح التقرير محلياً. ما انرفع لأي خادم.");
  } catch {
    if (token === request) notice("ما قدرنا نفتح الملف. اختر تقرير RiskBeacon بصيغة JSON.", true);
  }
});
$("resetDemo").addEventListener("click", () => {
  request++;
  updateReport(parseReport(DEMO));
  notice("رجعنا إلى البيانات التجريبية.");
});
updateReport(parseReport(DEMO));
