"use strict";
/* VIP Shield SPA. All dynamic text is inserted with textContent (never innerHTML) to prevent XSS. */
const UI = {
  en: {
    brandSub: "DIGITAL SECURITY PLATFORM", login: "Sign in", register: "Create account", email: "Email", password: "Password",
    name: "Full name", logout: "Sign out", overview: "Overview", phishing: "Phishing & Links", accounts: "Accounts", device: "Device",
    identity: "Identity", exposure: "Breach exposure", incidents: "Incidents", awareness: "Awareness", settings: "Settings", admin: "Admin",
    notice: "Academic prototype. Never type real passwords, OTP codes or recovery phrases anywhere in this app. Assess only what you own or are authorized to assess.",
    overall: "Overall risk", coverage: "Coverage", lowConf: "Low confidence: few areas assessed yet", trend: "vs previous",
    domains: "Risk by area", notAssessed: "Not assessed", priorities: "Priority actions", noPriorities: "Run some assessments to get a ranked action list.",
    history: "Risk history", beforeAfter: "Before / after", baseline: "First assessment", now: "Now", improved: "improvement",
    notifications: "Notifications", markRead: "Mark all read", none: "Nothing here yet.",
    msgText: "Suspicious message (Arabic or English)", analyze: "Analyze", linkCheck: "Check a link", url: "Link (text only, never opened)",
    why: "Why this result", wordsInfluence: "Words that raised the score", components: "Score components", ml: "AI model", rules: "Rules", urlc: "Links",
    verdict: "Verdict", score: "Score", findings: "Findings", recs: "Recommendations", limits: "Limits", saved: "Saved", report: "Report",
    platform: "Platform", label: "Account label", mfa: "Multi-factor authentication", mfa_none: "None", mfa_sms: "SMS codes", mfa_app: "Authenticator app", mfa_passkey_or_key: "Passkey / security key",
    unique_password: "Unique password (not reused)", password_manager: "I use a password manager", recovery_email_secured: "Recovery email is protected with MFA",
    recovery_phone_current: "Recovery phone is current", login_alerts: "Sign-in alerts are on", sessions_reviewed: "I reviewed active sessions recently",
    third_party_reviewed: "I reviewed third-party app access", password_not_shared: "Password is not shared with anyone", unknown_devices: "I see unknown devices/sessions",
    saveAccount: "Assess & save", myAccounts: "My accounts", securityScore: "Security score", delete: "Delete",
    screen_lock: "Screen lock", lock_none: "None", lock_pattern_or_short_pin: "Pattern / short PIN", lock_strong_pin_or_password: "Strong PIN / password", lock_biometric: "Biometric + strong PIN",
    patchAge: "Days since last security patch", os_supported: "OS still receives updates", encryption: "Storage encryption on", unknown_sources: "Installs from unknown sources allowed",
    rooted: "Rooted / jailbroken", scanner_enabled: "Built-in app scanning on", backup_enabled: "Backup enabled", find_my_device: "Find My Device on",
    sideloaded: "Apps installed outside the store", riskyPerm: "Apps with sensitive permissions to review", assessDevice: "Assess device",
    androidNote: "A planned Android agent can fill this automatically using official APIs only (see docs/ANDROID_ROADMAP.md).",
    officialIdentity: "Your official identity", displayName: "Display name", handles: "Official handles (platform=handle, one per line)", officialUrls: "Official links (https, one per line)",
    saveIdentity: "Save identity", checkSuspect: "Check a suspicious profile", suspectHandle: "Suspect handle", suspectName: "Suspect display name", suspectUrl: "Suspect profile link (https)",
    bio: "Suspect bio text", ageDays: "Account age (days)", usesPhoto: "Uses my photo / branding", iFlag: "I believe it is impersonating me", check: "Check",
    cases: "Cases", verify: "Verify integrity", intact: "Evidence is intact", tampered: "Evidence was modified!", status: "Status", hash: "Evidence hash",
    emailCheck: "Check email exposure (demo data)", checkEmail: "Check", demoNote: "Synthetic demo dataset only. Try demo.vip@example.test or leaked.finance@example.test.",
    pwCheck: "Check a password against common-password list (k-anonymity)", pwNote: "Your password never leaves this browser: only the first 5 characters of its SHA-1 hash are sent.",
    pwFound: "This password is in the common-password list. Do not use it.", pwNotFound: "Not in the small demo list (this does not prove it is strong).",
    newIncident: "Report an incident", incType: "What happened?", notes: "Notes (no passwords or codes)", open: "Open incident", progress: "Progress", close: "Close incident", reopenNo: "Closed",
    sim: "Is this message phishing?", isPhish: "Phishing", isLegit: "Legitimate", correct: "Correct!", wrong: "Not quite.", next: "Next", redFlags: "Red flags",
    stats: "Your results", attempts: "Attempts", fell: "Trusted a scam", falseAlarms: "False alarms", weak: "Weak spots", needMore: "Answer at least {n} scenarios to include awareness in your risk score.",
    language: "Language", exportData: "Export my data", deleteAccount: "Delete my account and data", confirmPw: "Confirm with your password", deleted: "Account deleted.",
    reportErr: "Is this result wrong? Report it", reportHelp: "Help improve the model. Only the text below is shared, after removing emails, phone numbers, IDs, card numbers, codes and link paths. Names are NOT removed automatically, so edit them out yourself. An administrator reviews every report.",
    shownAs: "Text that will be shared", thisIs: "This message is actually", consentFb: "I agree to share the text above to improve the model.", sendReport: "Send report", reported: "Thanks. Your report is waiting for review.",
    previewFb: "Preview what will be shared", fbQueue: "Model-error reports to review", approve: "Approve", reject: "Reject", modelSaid: "Model said", userSaid: "User says", noPending: "Nothing to review.",
    printReport: "Printable report", adminStats: "System statistics", users: "Users", disable: "Disable", enable: "Enable", audit: "Audit log",
    loading: "Working…", failed: "Something went wrong.", connect: "Cannot reach the server.",
    kinds: { phishing: "Phishing", url: "Link", account: "Account", device: "Device", email_exposure: "Exposure", identity: "Identity" }
  },
  ar: {
    brandSub: "منصة الأمان الرقمي", login: "تسجيل الدخول", register: "إنشاء حساب", email: "البريد الإلكتروني", password: "كلمة المرور",
    name: "الاسم الكامل", logout: "خروج", overview: "نظرة عامة", phishing: "التصيد والروابط", accounts: "الحسابات", device: "الجهاز",
    identity: "الهوية", exposure: "تسريب البيانات", incidents: "الحوادث", awareness: "التوعية", settings: "الإعدادات", admin: "الإدارة",
    notice: "نموذج أكاديمي. لا تكتب كلمات مرور حقيقية أو أكواد تحقق أو عبارات استرداد في أي مكان بالتطبيق. قيّم فقط ما تملكه أو مصرّح لك بتقييمه.",
    overall: "الخطر الكلي", coverage: "التغطية", lowConf: "ثقة منخفضة: مجالات قليلة تم تقييمها", trend: "مقارنة بالسابق",
    domains: "الخطر حسب المجال", notAssessed: "لم يُقيَّم", priorities: "إجراءات ذات أولوية", noPriorities: "نفّذ بعض التقييمات لتحصل على قائمة إجراءات مرتبة.",
    history: "سجل الخطر", beforeAfter: "قبل / بعد", baseline: "أول تقييم", now: "الآن", improved: "تحسّن",
    notifications: "الإشعارات", markRead: "تعليم الكل كمقروء", none: "لا شيء حتى الآن.",
    msgText: "رسالة مشبوهة (عربي أو إنجليزي)", analyze: "حلّل", linkCheck: "فحص رابط", url: "الرابط (نص فقط ولا يُفتح أبداً)",
    why: "لماذا هذه النتيجة", wordsInfluence: "كلمات رفعت الدرجة", components: "مكوّنات الدرجة", ml: "نموذج الذكاء الاصطناعي", rules: "القواعد", urlc: "الروابط",
    verdict: "الحكم", score: "الدرجة", findings: "النتائج", recs: "التوصيات", limits: "حدود النتيجة", saved: "تم الحفظ", report: "التقرير",
    platform: "المنصة", label: "اسم الحساب", mfa: "التحقق متعدد العوامل", mfa_none: "لا يوجد", mfa_sms: "رموز SMS", mfa_app: "تطبيق مصادقة", mfa_passkey_or_key: "مفتاح مرور / مفتاح أمان",
    unique_password: "كلمة مرور فريدة (غير مكررة)", password_manager: "أستخدم مدير كلمات مرور", recovery_email_secured: "بريد الاسترداد محمي بـ MFA",
    recovery_phone_current: "رقم الاسترداد محدّث", login_alerts: "تنبيهات تسجيل الدخول مفعّلة", sessions_reviewed: "راجعت الجلسات النشطة مؤخراً",
    third_party_reviewed: "راجعت صلاحيات التطبيقات الخارجية", password_not_shared: "كلمة المرور غير مشاركة مع أحد", unknown_devices: "أرى أجهزة/جلسات غير معروفة",
    saveAccount: "قيّم واحفظ", myAccounts: "حساباتي", securityScore: "درجة الأمان", delete: "حذف",
    screen_lock: "قفل الشاشة", lock_none: "لا يوجد", lock_pattern_or_short_pin: "نمط / رقم قصير", lock_strong_pin_or_password: "رقم سري قوي / كلمة مرور", lock_biometric: "بصمة + رقم قوي",
    patchAge: "عدد الأيام منذ آخر تحديث أمان", os_supported: "النظام ما زال يتلقى تحديثات", encryption: "تشفير التخزين مفعّل", unknown_sources: "التثبيت من مصادر غير معروفة مسموح",
    rooted: "الجهاز روت / جيلبريك", scanner_enabled: "فحص التطبيقات المدمج مفعّل", backup_enabled: "النسخ الاحتياطي مفعّل", find_my_device: "العثور على الجهاز مفعّل",
    sideloaded: "تطبيقات مثبتة من خارج المتجر", riskyPerm: "تطبيقات بصلاحيات حساسة تحتاج مراجعة", assessDevice: "قيّم الجهاز",
    androidNote: "سيقوم تطبيق أندرويد مخطط له بتعبئة هذه البيانات تلقائياً عبر الواجهات الرسمية فقط (راجع docs/ANDROID_ROADMAP.md).",
    officialIdentity: "هويتك الرسمية", displayName: "الاسم المعروض", handles: "المعرّفات الرسمية (المنصة=المعرّف، سطر لكل واحد)", officialUrls: "الروابط الرسمية (https، سطر لكل واحد)",
    saveIdentity: "احفظ الهوية", checkSuspect: "افحص ملفاً مشبوهاً", suspectHandle: "معرّف المشتبه به", suspectName: "الاسم المعروض للمشتبه به", suspectUrl: "رابط ملف المشتبه به (https)",
    bio: "نص السيرة الذاتية للحساب", ageDays: "عمر الحساب (أيام)", usesPhoto: "يستخدم صورتي / علامتي", iFlag: "أعتقد أنه ينتحل شخصيتي", check: "افحص",
    cases: "الحالات", verify: "تحقق من السلامة", intact: "الأدلة سليمة", tampered: "تم تعديل الأدلة!", status: "الحالة", hash: "بصمة الأدلة",
    emailCheck: "فحص تعرّض البريد (بيانات تجريبية)", checkEmail: "افحص", demoNote: "بيانات تركيبية للعرض فقط. جرّب demo.vip@example.test أو leaked.finance@example.test.",
    pwCheck: "فحص كلمة مرور مقابل قائمة الكلمات الشائعة (k-anonymity)", pwNote: "كلمة المرور لا تغادر المتصفح: يُرسل فقط أول 5 أحرف من بصمة SHA-1.",
    pwFound: "كلمة المرور موجودة في قائمة الكلمات الشائعة. لا تستخدمها.", pwNotFound: "غير موجودة في القائمة التجريبية الصغيرة (وهذا لا يثبت قوتها).",
    newIncident: "الإبلاغ عن حادث", incType: "ماذا حدث؟", notes: "ملاحظات (بدون كلمات مرور أو أكواد)", open: "افتح بلاغ", progress: "التقدم", close: "إغلاق البلاغ", reopenNo: "مغلق",
    sim: "هل هذه الرسالة تصيّد؟", isPhish: "تصيّد", isLegit: "سليمة", correct: "إجابة صحيحة!", wrong: "ليست صحيحة.", next: "التالي", redFlags: "علامات التحذير",
    stats: "نتائجك", attempts: "المحاولات", fell: "صدّقت احتيالاً", falseAlarms: "إنذارات خاطئة", weak: "نقاط الضعف", needMore: "أجب عن {n} سيناريوهات على الأقل ليدخل الوعي في درجة الخطر.",
    language: "اللغة", exportData: "تصدير بياناتي", deleteAccount: "حذف حسابي وبياناتي", confirmPw: "أكّد بكلمة المرور", deleted: "تم حذف الحساب.",
    reportErr: "النتيجة غلط؟ أبلغ عنها", reportHelp: "ساعد في تحسين النموذج. يتم إرسال النص أدناه فقط بعد حذف الإيميلات وأرقام الهاتف والهوية والبطاقات والأكواد ومسارات الروابط. الأسماء لا تُحذف تلقائيًا، فاحذفها بنفسك. يراجع مسؤول كل بلاغ.",
    shownAs: "النص الذي سيتم إرساله", thisIs: "هذه الرسالة في الحقيقة", consentFb: "أوافق على مشاركة النص أعلاه لتحسين النموذج.", sendReport: "إرسال البلاغ", reported: "شكرًا. بلاغك في انتظار المراجعة.",
    previewFb: "معاينة ما سيتم إرساله", fbQueue: "بلاغات أخطاء النموذج للمراجعة", approve: "اعتماد", reject: "رفض", modelSaid: "قال النموذج", userSaid: "يقول المستخدم", noPending: "لا شيء للمراجعة.",
    printReport: "تقرير قابل للطباعة", adminStats: "إحصاءات النظام", users: "المستخدمون", disable: "تعطيل", enable: "تفعيل", audit: "سجل التدقيق",
    loading: "جارٍ العمل…", failed: "حدث خطأ.", connect: "تعذر الوصول للخادم.",
    kinds: { phishing: "التصيد", url: "رابط", account: "حساب", device: "جهاز", email_exposure: "تسريب", identity: "هوية" }
  }
};
const DOMAIN_ICON = { phishing: "✉", accounts: "🔑", device: "📱", identity: "🪪", exposure: "🕳", awareness: "🎓" };
const state = { token: sessionStorage.getItem("vip_token"), user: null, lang: localStorage.getItem("vip_lang") || "ar", view: "overview", unread: 0 };
const T = k => (UI[state.lang][k] ?? UI.en[k] ?? k);
const $app = document.getElementById("app");

/* ------------------------------------------------------------------ helpers */
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k === "value") n.value = v;
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return n;
}
function toast(msg) { const t = el("div", { class: "toast" }, msg); document.body.append(t); setTimeout(() => t.remove(), 2600); }
function setLang(l) {
  state.lang = l; localStorage.setItem("vip_lang", l);
  document.documentElement.lang = l; document.documentElement.dir = l === "ar" ? "rtl" : "ltr";
}
async function api(path, { method = "GET", body, raw } = {}) {
  const sep = path.includes("?") ? "&" : "?";
  let res;
  try {
    res = await fetch(`/api${path}${sep}lang=${state.lang}`, {
      method, headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...(state.token ? { Authorization: "Bearer " + state.token } : {}) },
      body: body ? JSON.stringify(body) : undefined
    });
  } catch { throw new Error(T("connect")); }
  if (raw) { if (!res.ok) throw new Error(T("failed")); return res; }
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && state.token) { logout(); throw new Error(data.detail || T("failed")); }
  if (!res.ok) {
    let d = data.detail;
    if (Array.isArray(d)) d = d.map(x => x.msg).join("; ");
    throw new Error(d || T("failed"));
  }
  return data;
}
async function openReport(path) {
  try {
    const res = await api(path, { raw: true });
    const url = URL.createObjectURL(new Blob([await res.text()], { type: "text/html" }));
    const w = window.open(url, "_blank");
    if (w) w.addEventListener("load", () => setTimeout(() => URL.revokeObjectURL(url), 5000));
  } catch (e) { toast(e.message); }
}
function logout() { sessionStorage.removeItem("vip_token"); state.token = null; state.user = null; render(); }
function riskClass(r) { return r || ""; }
function colorFor(s) { return s >= 70 ? "var(--red)" : s >= 35 ? "var(--amber)" : "var(--teal)"; }
function bar(score) { return el("div", { class: "bar" }, el("i", { style: `width:${Math.max(2, score)}%;background:${colorFor(score)}` })); }
function list(items, cls) {
  return el("ul", {}, items.map(i => el("li", { class: i.severity ? "sev-" + i.severity : cls }, typeof i === "string" ? i : i.text)));
}
function checkbox(id, label, checked) {
  return el("label", { class: "chk" }, el("input", { type: "checkbox", id, checked: !!checked }), label);
}
function field(id, label, input) { return el("div", {}, el("label", { for: id }, label), input); }
function select(id, opts, value) {
  return el("select", { id }, opts.map(([v, t]) => el("option", { value: v, selected: v === value }, t)));
}
async function busy(btn, fn) {
  btn.disabled = true; const old = btn.textContent; btn.textContent = T("loading");
  try { return await fn(); } catch (e) { toast(e.message); } finally { btn.disabled = false; btn.textContent = old; }
}
function resultBlock(r, extra) {
  const wrap = el("div", { class: "res" },
    el("div", { class: "row" },
      el("div", {}, el("span", { class: "big " + riskClass(r.risk) }, r.score), el("span", { class: "sub" }, " /100")),
      el("div", {}, el("span", { class: "pill " + r.risk }, r.risk),
        r.assessment_id ? el("button", { class: "btn sec", onclick: () => openReport(`/report/${r.assessment_id}/html`) }, T("report")) : null)),
    r.verdict ? el("p", {}, el("b", {}, T("verdict") + ": "), r.verdict) : null,
    bar(r.score),
    r.findings?.length ? [el("h3", { style: "margin-top:12px" }, T("findings")), list(r.findings)] : null,
    r.recommendations?.length ? [el("h3", {}, T("recs")), list(r.recommendations.slice(0, 6))] : null,
    extra,
    r.limitations ? el("p", { class: "sub" }, T("limits") + ": " + r.limitations) : null);
  return wrap;
}

/* ------------------------------------------------------------------ auth screen */
function authView() {
  let mode = "login";
  const box = el("div", { class: "auth" });
  const draw = () => {
    box.replaceChildren(
      el("div", { class: "brand", style: "justify-content:center" }, el("img", { src: "/static/icon.svg", alt: "" }), el("div", {}, el("b", {}, "VIP SHIELD"), el("small", {}, T("brandSub")))),
      el("div", { class: "card" },
        el("div", { class: "tabs" },
          el("button", { class: "btn " + (mode === "login" ? "" : "sec"), onclick: () => { mode = "login"; draw(); } }, T("login")),
          el("button", { class: "btn " + (mode === "register" ? "" : "sec"), onclick: () => { mode = "register"; draw(); } }, T("register"))),
        mode === "register" ? field("a_name", T("name"), el("input", { type: "text", id: "a_name", autocomplete: "name" })) : null,
        field("a_email", T("email"), el("input", { type: "email", id: "a_email", autocomplete: "email" })),
        field("a_pw", T("password"), el("input", { type: "password", id: "a_pw", autocomplete: mode === "login" ? "current-password" : "new-password" })),
        el("div", { class: "err", id: "a_err" }),
        el("button", { class: "btn", id: "a_go", onclick: async ev => {
          const b = ev.target, g = i => document.getElementById(i)?.value || "";
          document.getElementById("a_err").textContent = "";
          try {
            b.disabled = true;
            const out = await api(mode === "login" ? "/auth/login" : "/auth/register", { method: "POST",
              body: mode === "login" ? { email: g("a_email"), password: g("a_pw") } : { email: g("a_email"), password: g("a_pw"), name: g("a_name"), lang: state.lang } });
            state.token = out.token; sessionStorage.setItem("vip_token", out.token); state.user = out.user;
            if (out.user.lang !== state.lang) setLang(out.user.lang);
            render();
          } catch (e) { document.getElementById("a_err").textContent = e.message; b.disabled = false; }
        } }, mode === "login" ? T("login") : T("register")),
        el("p", { class: "sub", style: "margin-top:14px" }, T("notice"))),
      el("p", { style: "text-align:center" }, el("button", { class: "btn sec", onclick: () => { setLang(state.lang === "ar" ? "en" : "ar"); draw(); } }, state.lang === "ar" ? "English" : "العربية")));
  };
  draw();
  return box;
}

/* ------------------------------------------------------------------ overview */
function gauge(score, risk) {
  const r = 70, c = Math.PI * r, off = c * (1 - (score ?? 0) / 100);
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 180 100"); svg.setAttribute("width", "220");
  const mk = (d, stroke, extra = {}) => { const p = document.createElementNS(svg.namespaceURI, "path"); p.setAttribute("d", d); p.setAttribute("fill", "none"); p.setAttribute("stroke", stroke); p.setAttribute("stroke-width", "14"); p.setAttribute("stroke-linecap", "round"); for (const [k, v] of Object.entries(extra)) p.setAttribute(k, v); return p; };
  const arc = "M20 90 A70 70 0 0 1 160 90";
  svg.append(mk(arc, "#1b2e44"), mk(arc, risk ? colorFor(score) : "#1b2e44", { "stroke-dasharray": c, "stroke-dashoffset": off }));
  const tx = document.createElementNS(svg.namespaceURI, "text");
  tx.setAttribute("x", "90"); tx.setAttribute("y", "86"); tx.setAttribute("text-anchor", "middle"); tx.setAttribute("font-size", "34"); tx.setAttribute("font-weight", "800"); tx.setAttribute("fill", "#edf5ff");
  tx.textContent = risk ? score : "—"; svg.append(tx);
  return svg;
}
function sparkline(points) {
  const w = 300, h = 60, svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`); svg.setAttribute("width", "100%"); svg.setAttribute("height", h);
  if (points.length < 2) return el("p", { class: "sub" }, T("none"));
  const xs = i => 4 + (i * (w - 8)) / (points.length - 1), ys = v => h - 4 - (v / 100) * (h - 8);
  const p = document.createElementNS(svg.namespaceURI, "polyline");
  p.setAttribute("points", points.map((v, i) => `${xs(i)},${ys(v)}`).join(" ")); p.setAttribute("fill", "none"); p.setAttribute("stroke", "#59ddc7"); p.setAttribute("stroke-width", "2.5");
  svg.append(p); return svg;
}
async function overviewView(root) {
  const [s, notes] = await Promise.all([api("/risk/summary"), api("/notifications")]);
  state.unread = notes.filter(n => !n.read).length;
  const delta = s.trend.delta;
  root.append(
    el("div", { class: "grid" },
      el("div", { class: "card" }, el("h3", {}, T("overall")),
        el("div", { style: "text-align:center" }, gauge(s.score, s.risk)),
        el("div", { class: "row" }, el("span", { class: "pill " + (s.risk || "") }, s.risk || T("notAssessed")),
          delta != null ? el("span", { class: "sub" }, `${T("trend")}: ${delta > 0 ? "+" : ""}${delta}`) : null),
        el("p", { class: "sub" }, `${T("coverage")}: ${s.coverage}%`), s.low_confidence ? el("p", { class: "err" }, T("lowConf")) : null,
        el("button", { class: "btn sec", onclick: () => openReport("/risk/report") }, T("printReport"))),
      el("div", { class: "card" }, el("h3", {}, T("domains")),
        s.domains.map(d => el("div", { class: "dom" }, el("span", {}, `${DOMAIN_ICON[d.key] || ""} ${d.label}`),
          d.assessed ? bar(d.score) : el("span", { class: "sub" }, T("notAssessed")), d.assessed ? el("b", { class: d.risk }, d.score) : ""))),
      el("div", { class: "card full" }, el("h3", {}, T("priorities")),
        s.priorities.length ? el("table", { class: "tbl" }, s.priorities.map((p, i) => el("tr", {},
          el("td", {}, i + 1), el("td", { class: "sev-" + p.severity }, p.text), el("td", { class: "sub" }, p.domain_label)))) : el("p", { class: "sub" }, T("noPriorities"))),
      el("div", { class: "card" }, el("h3", {}, T("history")), sparkline(s.history.map(h => h.score)),
        s.before_after ? el("p", { class: "sub" }, `${T("beforeAfter")}: ${s.before_after.baseline_score} → ${s.before_after.current_score} (${s.before_after.improvement >= 0 ? "+" : ""}${s.before_after.improvement} ${T("improved")})`) : null),
      el("div", { class: "card" }, el("div", { class: "row" }, el("h3", {}, T("notifications")),
        el("button", { class: "btn sec", style: "margin:0", onclick: async () => { await api("/notifications/read", { method: "POST" }); state.unread = 0; render(); } }, T("markRead"))),
        notes.length ? el("ul", {}, notes.slice(0, 8).map(n => el("li", { class: n.read ? "sub" : "sev-" + (n.level === "high" ? "high" : "medium") }, n.text))) : el("p", { class: "sub" }, T("none")))));
}

/* ------------------------------------------------------------------ report a wrong verdict */
function feedbackBox(text, r) {
  const box = el("details", { class: "card", style: "margin-top:12px" }, el("summary", {}, "⚑ " + T("reportErr")));
  const shown = el("textarea", { id: "fb_text", maxlength: 10000, dir: "auto" });
  const label = el("select", { id: "fb_label" }, ["phishing", "legitimate"].map(v => el("option", { value: v }, v === "phishing" ? T("isPhish") : T("isLegit"))));
  const consent = el("input", { type: "checkbox", id: "fb_consent" });
  const status = el("p", { class: "sub" });
  const refresh = async () => { const p = await api("/feedback/preview", { method: "POST", body: { text } }); shown.value = p.scrubbed; };
  box.addEventListener("toggle", () => { if (box.open) refresh().catch(() => {}); });
  box.append(el("p", { class: "sub" }, T("reportHelp")),
    field("fb_text", T("shownAs"), shown), field("fb_label", T("thisIs"), label),
    el("label", { class: "row" }, consent, " ", T("consentFb")),
    el("button", { class: "btn", onclick: ev => busy(ev.target, async () => {
      await api("/feedback", { method: "POST", body: { text: shown.value, user_label: label.value, consent: consent.checked } });
      status.textContent = T("reported"); toast(T("reported"));
    }) }, T("sendReport")), status);
  return box;
}

/* ------------------------------------------------------------------ phishing + links */
function phishingView(root) {
  const out1 = el("div"), out2 = el("div");
  root.append(el("div", { class: "grid" },
    el("div", { class: "card" }, el("h3", {}, "✉ " + T("phishing")),
      field("p_text", T("msgText"), el("textarea", { id: "p_text", maxlength: 10000 })),
      el("button", { class: "btn", onclick: ev => busy(ev.target, async () => {
        const r = await api("/scan/phishing", { method: "POST", body: { text: document.getElementById("p_text").value } });
        const extra = el("div", {},
          el("h3", { style: "margin-top:12px" }, T("why")),
          el("p", { class: "sub" }, `${T("components")}: ${T("ml")} ${r.components.ml} · ${T("rules")} ${r.components.rules} · ${T("urlc")} ${r.components.url}`),
          r.attribution.length ? el("p", {}, T("wordsInfluence") + ": ", r.attribution.map(a => el("span", { class: "tok" }, `${a.token} +${a.delta}`))) : null,
          r.urls.map(u => el("div", {}, el("code", {}, u.url), " ", el("b", { class: u.risk >= 60 ? "HIGH" : u.risk >= 30 ? "MEDIUM" : "LOW" }, u.risk), list(u.signals))));
        out1.replaceChildren(resultBlock(r, extra), feedbackBox(document.getElementById("p_text").value, r));
      }) }, T("analyze")), out1),
    el("div", { class: "card" }, el("h3", {}, "🔗 " + T("linkCheck")),
      field("u_url", T("url"), el("input", { type: "text", id: "u_url", maxlength: 2000, dir: "ltr" })),
      el("button", { class: "btn", onclick: ev => busy(ev.target, async () => {
        out2.replaceChildren(resultBlock(await api("/scan/url", { method: "POST", body: { url: document.getElementById("u_url").value } })));
      }) }, T("check")), out2)));
}

/* ------------------------------------------------------------------ accounts */
async function accountsView(root) {
  const accts = await api("/accounts");
  const out = el("div");
  const flags = ["unique_password", "password_manager", "recovery_email_secured", "recovery_phone_current", "login_alerts", "sessions_reviewed", "third_party_reviewed", "password_not_shared"];
  root.append(el("div", { class: "grid" },
    el("div", { class: "card" }, el("h3", {}, "🔑 " + T("accounts")),
      field("c_platform", T("platform"), el("input", { type: "text", id: "c_platform", placeholder: "Gmail, Instagram…" })),
      field("c_label", T("label"), el("input", { type: "text", id: "c_label" })),
      field("c_mfa", T("mfa"), select("c_mfa", [["none", T("mfa_none")], ["sms", T("mfa_sms")], ["app", T("mfa_app")], ["passkey_or_key", T("mfa_passkey_or_key")]], "sms")),
      flags.map(f => checkbox("c_" + f, T(f), false)), checkbox("c_unknown_devices", T("unknown_devices"), false),
      el("button", { class: "btn", onclick: ev => busy(ev.target, async () => {
        const g = i => document.getElementById(i);
        const body = { platform: g("c_platform").value, label: g("c_label").value, mfa: g("c_mfa").value, unknown_devices: g("c_unknown_devices").checked };
        flags.forEach(f => body[f] = g("c_" + f).checked);
        const r = await api("/accounts", { method: "POST", body });
        out.replaceChildren(resultBlock(r, el("p", {}, `${T("securityScore")}: `, el("b", {}, r.security_score))));
        toast(T("saved"));
      }) }, T("saveAccount")), out),
    el("div", { class: "card" }, el("h3", {}, T("myAccounts")),
      accts.length ? accts.map(a => el("div", { class: "step", style: "display:block" },
        el("div", { class: "row" }, el("b", {}, `${a.platform} · ${a.label}`), el("span", { class: "pill " + a.risk }, `${T("securityScore")} ${a.security_score}`)),
        bar(a.score), list(a.findings.slice(0, 3)),
        el("button", { class: "btn danger", onclick: async () => { await api("/accounts/" + a.id, { method: "DELETE" }); render(); } }, T("delete")))) : el("p", { class: "sub" }, T("none")))));
}

/* ------------------------------------------------------------------ device */
function deviceView(root) {
  const out = el("div");
  const bools = ["os_supported", "encryption", "scanner_enabled", "backup_enabled", "find_my_device"];
  root.append(el("div", { class: "card" }, el("h3", {}, "📱 " + T("device")), el("p", { class: "notice" }, T("androidNote")),
    field("d_lock", T("screen_lock"), select("d_lock", ["none", "pattern_or_short_pin", "strong_pin_or_password", "biometric"].map(v => [v, T("lock_" + v)]), "strong_pin_or_password")),
    field("d_patch", T("patchAge"), el("input", { type: "number", id: "d_patch", min: 0, max: 5000, value: 30 })),
    bools.map(b => checkbox("d_" + b, T(b), true)), checkbox("d_unknown_sources", T("unknown_sources"), false), checkbox("d_rooted", T("rooted"), false),
    field("d_side", T("sideloaded"), el("input", { type: "number", id: "d_side", min: 0, max: 500, value: 0 })),
    field("d_perm", T("riskyPerm"), el("input", { type: "number", id: "d_perm", min: 0, max: 500, value: 0 })),
    el("button", { class: "btn", onclick: ev => busy(ev.target, async () => {
      const g = i => document.getElementById(i);
      const body = { source: "manual", screen_lock: g("d_lock").value, os_patch_age_days: g("d_patch").value === "" ? null : +g("d_patch").value,
        unknown_sources: g("d_unknown_sources").checked, rooted: g("d_rooted").checked, sideloaded_apps: +g("d_side").value || 0, risky_permission_apps: +g("d_perm").value || 0 };
      bools.forEach(b => body[b] = g("d_" + b).checked);
      out.replaceChildren(resultBlock(await api("/scan/device", { method: "POST", body })));
    }) }, T("assessDevice")), out));
}

/* ------------------------------------------------------------------ identity */
async function identityView(root) {
  const [ids, cases] = await Promise.all([api("/identities"), api("/identity/cases")]);
  const out = el("div");
  const parseHandles = txt => Object.fromEntries(txt.split("\n").map(l => l.split("=").map(x => x.trim())).filter(p => p[0] && p[1]));
  const left = el("div", { class: "card" }, el("h3", {}, "🪪 " + T("officialIdentity")),
    ids.map(i => el("div", { class: "step", style: "display:block" }, el("b", {}, i.display_name),
      el("div", { class: "sub" }, Object.entries(i.handles).map(([k, v]) => `${k}: ${v}`).join(" · ")),
      el("button", { class: "btn danger", onclick: async () => { await api("/identities/" + i.id, { method: "DELETE" }); render(); } }, T("delete")))),
    field("i_name", T("displayName"), el("input", { type: "text", id: "i_name" })),
    field("i_handles", T("handles"), el("textarea", { id: "i_handles", dir: "ltr", placeholder: "instagram=my.handle" })),
    field("i_urls", T("officialUrls"), el("textarea", { id: "i_urls", dir: "ltr", placeholder: "https://example.com" })),
    el("button", { class: "btn", onclick: ev => busy(ev.target, async () => {
      await api("/identities", { method: "POST", body: { display_name: document.getElementById("i_name").value, handles: parseHandles(document.getElementById("i_handles").value), official_urls: document.getElementById("i_urls").value.split("\n").map(s => s.trim()).filter(Boolean) } });
      render();
    }) }, T("saveIdentity")));
  const right = ids.length ? el("div", { class: "card" }, el("h3", {}, T("checkSuspect")),
    field("s_id", T("displayName"), select("s_id", ids.map(i => [i.id, i.display_name]), ids[0].id)),
    field("s_plat", T("platform"), el("input", { type: "text", id: "s_plat", placeholder: "instagram" })),
    field("s_handle", T("suspectHandle"), el("input", { type: "text", id: "s_handle", dir: "ltr" })),
    field("s_name", T("suspectName"), el("input", { type: "text", id: "s_name" })),
    field("s_url", T("suspectUrl"), el("input", { type: "text", id: "s_url", dir: "ltr" })),
    field("s_bio", T("bio"), el("textarea", { id: "s_bio", maxlength: 500 })),
    field("s_age", T("ageDays"), el("input", { type: "number", id: "s_age", min: 0 })),
    checkbox("s_photo", T("usesPhoto"), false), checkbox("s_flag", T("iFlag"), false),
    el("button", { class: "btn", onclick: ev => busy(ev.target, async () => {
      const g = i => document.getElementById(i);
      const r = await api("/identity/check", { method: "POST", body: { identity_id: +g("s_id").value, platform: g("s_plat").value, handle: g("s_handle").value, display_name: g("s_name").value,
        profile_url: g("s_url").value, bio: g("s_bio").value, account_age_days: g("s_age").value === "" ? null : +g("s_age").value, uses_my_photo: g("s_photo").checked, user_confirmed_suspicious: g("s_flag").checked } });
      out.replaceChildren(resultBlock(r, el("p", { class: "sub" }, `${T("hash")}: `, el("code", {}, r.evidence_hash))));
      drawCases(await api("/identity/cases"));
    }) }, T("check")), out) : el("div", { class: "card" }, el("p", { class: "sub" }, T("officialIdentity")));
  const caseCard = el("div", { class: "card full" });
  const drawCases = cases => caseCard.replaceChildren(el("h3", {}, T("cases")), cases.length ? el("table", { class: "tbl" }, cases.map(c => el("tr", {},
    el("td", {}, `#${c.id}`), el("td", {}, `${c.platform} ${c.suspect_handle}`), el("td", { class: c.risk }, c.score), el("td", {}, c.status),
    el("td", {}, el("button", { class: "btn sec", style: "margin:0", onclick: async ev => { const v = await api(`/identity/cases/${c.id}/verify`); ev.target.textContent = v.intact ? "✔ " + T("intact") : "✖ " + T("tampered"); } }, T("verify")),
      " ", el("button", { class: "btn sec", style: "margin:0", onclick: () => openReport(`/identity/cases/${c.id}/report`) }, T("report")),
      " ", el("select", { onchange: async ev => { await api("/identity/cases/" + c.id, { method: "PATCH", body: { status: ev.target.value } }); toast(T("saved")); } },
        ["open", "reported", "resolved", "dismissed"].map(s => el("option", { value: s, selected: s === c.status }, s))))))) : el("p", { class: "sub" }, T("none")));
  drawCases(cases);
  root.append(el("div", { class: "grid" }, left, right, caseCard));
}

/* ------------------------------------------------------------------ exposure */
function exposureView(root) {
  const out = el("div"), out2 = el("div");
  const sha1hex = async s => [...new Uint8Array(await crypto.subtle.digest("SHA-1", new TextEncoder().encode(s)))].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  root.append(el("div", { class: "grid" },
    el("div", { class: "card" }, el("h3", {}, "🕳 " + T("emailCheck")), el("p", { class: "notice" }, T("demoNote")),
      field("e_mail", T("email"), el("input", { type: "email", id: "e_mail", dir: "ltr" })),
      el("button", { class: "btn", onclick: ev => busy(ev.target, async () => {
        const r = await api("/scan/email-exposure", { method: "POST", body: { email: document.getElementById("e_mail").value } });
        out.replaceChildren(resultBlock(r, r.breaches.map(b => el("p", { class: "sub" }, `${b.name} (${b.date}): ${b.data.join("، ")}`))));
      }) }, T("checkEmail")), out),
    el("div", { class: "card" }, el("h3", {}, "🔐 " + T("pwCheck")), el("p", { class: "notice" }, T("pwNote")),
      field("e_pw", T("password"), el("input", { type: "password", id: "e_pw", autocomplete: "off" })),
      el("button", { class: "btn", onclick: ev => busy(ev.target, async () => {
        const h = await sha1hex(document.getElementById("e_pw").value);
        const r = await api("/breach/password-range/" + h.slice(0, 5));
        const hit = r.suffixes.includes(h.slice(5));
        document.getElementById("e_pw").value = "";
        out2.replaceChildren(el("p", { class: hit ? "err" : "sub" }, hit ? T("pwFound") : T("pwNotFound")));
      }) }, T("check")), out2)));
}

/* ------------------------------------------------------------------ incidents */
async function incidentsView(root) {
  const [types, incs] = await Promise.all([api("/incidents/types"), api("/incidents")]);
  const newCard = el("div", { class: "card" }, el("h3", {}, "🚨 " + T("newIncident")),
    field("n_type", T("incType"), select("n_type", types.map(t => [t.type, t.label]), types[0].type)),
    field("n_plat", T("platform"), el("input", { type: "text", id: "n_plat" })),
    field("n_notes", T("notes"), el("textarea", { id: "n_notes", maxlength: 500 })),
    el("button", { class: "btn", onclick: ev => busy(ev.target, async () => {
      await api("/incidents", { method: "POST", body: { type: document.getElementById("n_type").value, platform: document.getElementById("n_plat").value, notes: document.getElementById("n_notes").value } }); render();
    }) }, T("open")));
  const cards = incs.map(i => el("div", { class: "card" },
    el("div", { class: "row" }, el("h3", {}, `#${i.id} ${i.type_label}`), el("span", { class: "pill " + (i.status === "open" ? "HIGH" : "LOW") }, i.status === "open" ? i.progress + "%" : T("reopenNo"))),
    bar(i.progress),
    i.steps.map(s => el("label", { class: "step" }, el("input", { type: "checkbox", checked: s.done, disabled: i.status !== "open", onchange: async ev => {
      await api(`/incidents/${i.id}/steps`, { method: "POST", body: { step: s.id, done: ev.target.checked } }); render(); } }), el("span", {}, s.text))),
    el("div", { class: "row" }, i.status === "open" ? el("button", { class: "btn", onclick: async () => { await api(`/incidents/${i.id}/close`, { method: "POST" }); render(); } }, T("close")) : el("span"),
      el("button", { class: "btn sec", onclick: () => openReport(`/incidents/${i.id}/report`) }, T("report")))));
  root.append(el("div", { class: "grid" }, newCard, cards));
}

/* ------------------------------------------------------------------ awareness */
async function awarenessView(root) {
  const [sc, sm] = await Promise.all([api("/awareness/scenarios"), api("/awareness/summary")]);
  let idx = Math.floor(Math.random() * sc.length);
  const play = el("div", { class: "card" });
  const draw = () => {
    const s = sc[idx];
    play.replaceChildren(el("h3", {}, "🎓 " + T("sim")), el("p", { class: "notice", style: "font-size:15px" }, s.text),
      el("div", { class: "row" }, ["phishing", "legitimate"].map(d => el("button", { class: "btn" + (d === "legitimate" ? " sec" : ""), onclick: async ev => {
        const r = await api("/awareness/answer", { method: "POST", body: { scenario_id: s.id, decision: d } });
        play.append(el("div", { class: "res" }, el("b", { class: r.correct ? "LOW" : "HIGH" }, r.correct ? T("correct") : T("wrong")), el("p", {}, r.why),
          r.red_flags.length ? [el("b", {}, T("redFlags") + ":"), list(r.red_flags)] : null,
          el("button", { class: "btn", onclick: () => { idx = (idx + 1) % sc.length; draw(); } }, T("next"))));
        play.querySelectorAll(".row .btn").forEach(b => b.disabled = true);
      } }, d === "phishing" ? T("isPhish") : T("isLegit")))));
  };
  draw();
  root.append(el("div", { class: "grid" }, play, el("div", { class: "card" }, el("h3", {}, T("stats")),
    el("p", {}, `${T("attempts")}: ${sm.attempts} · ✔ ${sm.correct}`), el("p", {}, `${T("fell")}: ${sm.fell_for_phishing} · ${T("falseAlarms")}: ${sm.false_alarms}`),
    sm.risk == null ? el("p", { class: "sub" }, T("needMore").replace("{n}", sm.min_attempts)) : el("p", {}, el("b", { class: sm.risk >= 35 ? "MEDIUM" : "LOW" }, `${T("score")}: ${sm.risk}`)),
    sm.weak_spots.length ? [el("b", {}, T("weak") + ":"), el("ul", {}, sm.weak_spots.map(w => el("li", {}, `${w.label} ×${w.count}`)))] : null)));
}

/* ------------------------------------------------------------------ settings + admin */
function settingsView(root) {
  root.append(el("div", { class: "grid" }, el("div", { class: "card" }, el("h3", {}, T("language")),
    el("button", { class: "btn sec", onclick: async () => { const l = state.lang === "ar" ? "en" : "ar"; setLang(l); await api("/me", { method: "PATCH", body: { lang: l } }); render(); } }, state.lang === "ar" ? "English" : "العربية"),
    el("h3", { style: "margin-top:20px" }, T("exportData")),
    el("button", { class: "btn sec", onclick: async () => {
      const data = await api("/me/export"); const a = el("a", { href: URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" })), download: "vip-shield-export.json" }); a.click();
    } }, T("exportData"))),
    el("div", { class: "card" }, el("h3", {}, T("deleteAccount")), field("x_pw", T("confirmPw"), el("input", { type: "password", id: "x_pw", autocomplete: "current-password" })),
      el("button", { class: "btn danger", onclick: ev => busy(ev.target, async () => { await api("/me", { method: "DELETE", body: { password: document.getElementById("x_pw").value } }); toast(T("deleted")); logout(); }) }, T("deleteAccount")))));
}
async function adminView(root) {
  const [st, users, audit, fbq] = await Promise.all([api("/admin/stats"), api("/admin/users"), api("/admin/audit?limit=30"), api("/admin/feedback")]);
  const decide = async (id, decision) => { await api(`/admin/feedback/${id}/review`, { method: "POST", body: { decision } }); toast(T("saved")); render(); };
  root.append(el("div", { class: "grid" },
    el("div", { class: "card full" }, el("h3", {}, "⚑ " + T("fbQueue")),
      fbq.items.length ? fbq.items.map(i => el("div", { style: "border-top:1px solid var(--line,#ddd);padding:8px 0" },
        el("p", { dir: "auto", style: "white-space:pre-wrap" }, i.text_scrubbed),
        el("p", { class: "sub" }, `${T("modelSaid")}: ${i.model_label} (${i.model_score}) · ${T("userSaid")}: ${i.user_label}`),
        el("button", { class: "btn", style: "margin:0 6px 0 0", onclick: () => decide(i.id, "approve") }, T("approve")),
        el("button", { class: "btn sec", style: "margin:0", onclick: () => decide(i.id, "reject") }, T("reject")))) : el("p", { class: "sub" }, T("noPending"))),
    el("div", { class: "card" }, el("h3", {}, T("adminStats")), el("pre", { class: "sub", dir: "ltr", style: "white-space:pre-wrap" }, JSON.stringify(st, null, 1))),
    el("div", { class: "card" }, el("h3", {}, T("users")), el("table", { class: "tbl" }, users.map(u => el("tr", {}, el("td", {}, u.email), el("td", {}, u.role),
      el("td", {}, u.id === state.user.id ? "" : el("button", { class: "btn sec", style: "margin:0", onclick: async () => { await api("/admin/users/" + u.id, { method: "PATCH", body: { is_active: !u.is_active } }); render(); } }, u.is_active ? T("disable") : T("enable"))))))),
    el("div", { class: "card full" }, el("h3", {}, T("audit")), el("table", { class: "tbl", dir: "ltr" }, audit.map(a => el("tr", {}, el("td", {}, a.created_at.slice(0, 19)), el("td", {}, a.user_id ?? "-"), el("td", {}, a.action), el("td", {}, a.detail)))))));
}

/* ------------------------------------------------------------------ shell */
const VIEWS = { overview: overviewView, phishing: phishingView, accounts: accountsView, device: deviceView, identity: identityView, exposure: exposureView, incidents: incidentsView, awareness: awarenessView, settings: settingsView, admin: adminView };
const ICONS = { overview: "◎", phishing: "✉", accounts: "🔑", device: "📱", identity: "🪪", exposure: "🕳", incidents: "🚨", awareness: "🎓", settings: "⚙", admin: "🛡" };
async function render() {
  document.documentElement.lang = state.lang; document.documentElement.dir = state.lang === "ar" ? "rtl" : "ltr";
  if (!state.token) { $app.replaceChildren(authView()); return; }
  if (!state.user) {
    try { state.user = await api("/me"); if (state.user.lang !== state.lang && !localStorage.getItem("vip_lang")) setLang(state.user.lang); } catch { return; }
  }
  const names = Object.keys(VIEWS).filter(v => v !== "admin" || state.user.role === "admin");
  const nav = el("nav", { id: "nav" }, el("div", { class: "brand" }, el("img", { src: "/static/icon.svg", alt: "" }), el("div", {}, el("b", {}, "VIP SHIELD"), el("small", {}, T("brandSub")))),
    names.map(v => el("button", { class: state.view === v ? "on" : "", onclick: () => { state.view = v; document.getElementById("nav")?.classList.remove("open"); render(); } },
      el("span", {}, ICONS[v]), T(v), v === "overview" && state.unread ? el("span", { class: "badge-n" }, state.unread) : null)),
    el("button", { onclick: logout, style: "margin-top:18px" }, el("span", {}, "⏻"), T("logout")));
  const main = el("main", {}, el("div", { class: "top" }, el("div", {}, el("h2", {}, T(state.view)), el("p", { class: "sub" }, state.user.name))), el("p", { class: "notice" }, T("notice")));
  $app.replaceChildren(el("div", { class: "mobile-top" }, el("b", {}, "VIP SHIELD"), el("button", { class: "btn sec", style: "margin:0", onclick: () => document.getElementById("nav").classList.toggle("open") }, "☰")), el("div", { class: "shell" }, nav, main));
  try { await VIEWS[state.view](main); } catch (e) { main.append(el("p", { class: "err" }, e.message)); }
}
if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
render();
