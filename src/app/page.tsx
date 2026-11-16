"use client";

import { useState, useEffect, useCallback, useRef, useMemo } from "react";
import { generateNamePrefix } from "@/lib/utils";
import { WORKER_URL } from "@/lib/config";

function generatePassword(): string {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789!@#$%^&*";
  return Array.from(crypto.getRandomValues(new Uint8Array(12)))
    .map(b => chars[b % chars.length]).join("");
}

interface TagRule { tag: string; target: string; label?: string; }
interface PwEntry {
  address: string;
  password: string;
  label: string;
  created_at: number;
  updated_at: number;
  last_link_received_at: number | null;
}
interface Email {
  id: string;
  to: string;
  from: string;
  subject: string;
  text: string;
  html: string;
  timestamp: number;
}

type QuotaScope = "both" | "tag" | "domain";

function formatTime(ts: number) {
  return new Date(ts).toLocaleString("zh-CN", {
    year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit",
  });
}

function extractLinks(html: string, text: string): string[] {
  const links: string[] = [];
  const seen = new Set<string>();
  const re = /https?:\/\/[^\s"'<>)]+/g;
  for (const src of [html, text]) {
    let m;
    while ((m = re.exec(src)) !== null) {
      const url = m[0].replace(/[.,;!?]+$/, "");
      if (!seen.has(url)) { seen.add(url); links.push(url); }
    }
  }
  return links;
}

function extractVerificationLink(html: string, text: string, preferredLink?: string | null): string | null {
  const links = [
    ...(preferredLink ? [preferredLink] : []),
    ...extractLinks(html, text),
  ];
  const uniqueLinks = Array.from(new Set(links.map((link) => link.replace(/&amp;/gi, "&"))));

  const isVerificationUrl = (url: string) =>
    /verify|verification|confirm|confirmation|activate|activation|magic|login|sign-?in|auth|token|code/i.test(url);

  const serviceMatch = uniqueLinks.find((url) =>
    /(?:^|\/\/|\.)(elevenlabs\.io|elevenlabs\.com|gladia\.io|pixverse\.ai|groq\.com)\b/i.test(url) &&
    isVerificationUrl(url)
  );
  if (serviceMatch) return serviceMatch;

  const trustedServiceLink = uniqueLinks.find((url) =>
    /(?:^|\/\/|\.)(elevenlabs\.io|elevenlabs\.com|groq\.com)\b/i.test(url)
  );
  if (trustedServiceLink) return trustedServiceLink;

  return uniqueLinks.find(isVerificationUrl) || null;
}

function stripHtml(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&#(\d+);/g, (_m, code) => String.fromCharCode(Number(code)))
    .replace(/\s+/g, " ")
    .trim();
}

function extractVerificationCode(html: string, text: string, subject = ""): string | null {
  const content = [subject, stripHtml(html), text]
    .filter(Boolean)
    .join("\n")
    .replace(/\s+/g, " ");

  const cleanCode = (value: string): string | null => {
    const code = value.replace(/[\s-]/g, "").toUpperCase();
    if (!/^(?=.*\d)[A-Z0-9]{4,8}$/.test(code)) return null;
    if (/[A-Z]{3,}/.test(code)) return null;
    if (/^(19|20)\d{2}$/.test(code)) return null;
    if (/^[A-F0-9]{8}$/i.test(code)) return null;
    if (/^(?:0000|1111|1234|123456|654321)$/.test(code)) return null;
    return code;
  };

  if (/gladia|app\.gladia\.io/i.test(content)) {
    const gladiaPatterns = [
      /(?:code below|enter the code|confirmation page|verify your gladia account)[\s\S]{0,260}?\b([0-9](?:[\s-]+[0-9]){5})\b/i,
      /\b([0-9](?:[\s-]+[0-9]){5})\b[\s\S]{0,260}?(?:gladia|confirmation page|sign[ -]?up)/i,
      /(?:verification|verify|code)[\s\S]{0,160}?\b(\d{6})\b/i,
    ];
    for (const pattern of gladiaPatterns) {
      const match = content.match(pattern);
      const code = match?.[1] ? cleanCode(match[1]) : null;
      if (code) return code;
    }
  }

  const contextPatterns = [
    /(?:pixverse|app\.pixverse\.ai)[\s\S]{0,180}?\b([0-9](?:[\s-]?[0-9]){3,7})\b/i,
    /\b([0-9](?:[\s-]?[0-9]){3,7})\b[\s\S]{0,180}?(?:pixverse|app\.pixverse\.ai)/i,
    /(?:验证码|驗證碼|校验码|驗證代碼|动态码|安全码|认证码|verification\s*code|security\s*code|confirm(?:ation)?\s*code|login\s*code|sign[ -]?in\s*code|one[-\s]?time\s*code|passcode|otp|2fa|code)[\s\S]{0,90}?\b([A-Z0-9](?:[\s-]?[A-Z0-9]){3,7})\b/i,
    /\b([A-Z0-9](?:[\s-]?[A-Z0-9]){3,7})\b[\s\S]{0,40}?(?:验证码|驗證碼|verification\s*code|security\s*code|otp|2fa|passcode)/i,
  ];

  for (const pattern of contextPatterns) {
    const match = content.match(pattern);
    const code = match?.[1] ? cleanCode(match[1]) : null;
    if (code) return code;
  }

  const likelyVerificationEmail = /gladia|pixverse|verification|verify|security|login|sign[ -]?in|one[-\s]?time|otp|passcode|验证码|驗證碼|安全码/i.test(content);
  if (!likelyVerificationEmail) return null;

  const candidates = [...content.matchAll(/\b(?=[A-Z0-9\s-]*\d)[A-Z0-9](?:[\s-]?[A-Z0-9]){3,7}\b/gi)]
    .map((match) => cleanCode(match[0]))
    .filter((code): code is string => Boolean(code));

  return candidates[0] || null;
}

type MailCategory = "all" | "verification" | "ads" | "other";

function classifyEmail(email: { from?: string; subject?: string; activationLink?: string | null }): Exclude<MailCategory, "all"> {
  const haystack = `${email.from || ""} ${email.subject || ""}`.toLowerCase();

  const verificationPatterns = [
    /pixverse/,
    /elevenlabs|gladia|groq/,
    /verification|verify|confirm|confirmation|security|login|sign[ -]?in|otp|2fa|passcode|one[ -]?time|code/,
    /验证码|验证|校验|动态码|安全码|登录|登陆|确认|认证/,
  ];
  if (email.activationLink || verificationPatterns.some((pattern) => pattern.test(haystack))) {
    return "verification";
  }

  const adPatterns = [
    /newsletter|promotion|promo|marketing|campaign|offer|discount|sale|deal|coupon|trial|webinar|digest|subscribe|unsubscribe/,
    /no-?reply@.*(mailchimp|sendgrid|hubspot|klaviyo|mailgun|postmark|substack|beehiiv|customer\.io)/,
    /广告|推广|促销|优惠|折扣|订阅|营销|活动|推荐|特价|会员|newsletter|退订/,
  ];
  if (adPatterns.some((pattern) => pattern.test(haystack))) {
    return "ads";
  }

  return "other";
}

function isLinkVerificationEmail(email: { from?: string; subject?: string; activationLink?: string | null }): boolean {
  if (email.activationLink) return true;
  const haystack = `${email.from || ""} ${email.subject || ""}`.toLowerCase();
  return /elevenlabs|groq|verify your email|confirm your email|magic link|sign[ -]?in link|login link/.test(haystack);
}


// ── Generate Email Panel (per-tag address generator) ───────────────────────
function GenerateEmailPanel({ tag, allDomains, adminToken, sseDisabled }: { tag: string; allDomains: string[]; adminToken: string; sseDisabled?: boolean }) {
  const [domainQuotas, setDomainQuotas] = useState<Record<string, { used: number; limit: number; hourlyUsed: number; hourlyLimit: number }>>({});
  const [tagQuota, setTagQuota] = useState<{ used: number; limit: number; remaining: number } | null>(null);
  const [quotaScope, setQuotaScope] = useState<QuotaScope>("both");
  const [generated, setGenerated] = useState("");
  const [toast, setToast] = useState<string | null>(null);
  const [poolOpen, setPoolOpen] = useState(false);
  // Which domains are enabled in the random pool (localStorage-backed, per tag)
  const [enabledDomains, setEnabledDomains] = useState<Set<string>>(new Set());
  const [poolReady, setPoolReady] = useState(false);
  const [quotasLoaded, setQuotasLoaded] = useState(false);

  const showToast = (msg: string) => { setToast(msg); setTimeout(() => setToast(null), 2500); };
  const copy = async (text: string) => {
    try { await navigator.clipboard.writeText(text); showToast("✅ 邮箱已复制"); }
    catch { showToast("❌ 复制失败"); }
  };

  const loadDomainQuotas = useCallback(async (domainList: string[]) => {
    try {
      const res = await fetch(`${WORKER_URL}/api/domain-quotas`);
      if (!res.ok) return;
      const data = await res.json() as { daily: Record<string, number>; hourly: Record<string, number>; hourlyLimit: number; dailyLimit: number; quotaScope?: QuotaScope };
      setQuotaScope(data.quotaScope || "both");
      const q: Record<string, { used: number; limit: number; hourlyUsed: number; hourlyLimit: number }> = {};
      for (const d of domainList) {
        q[d] = {
          used: data.daily[d.toLowerCase()] || 0,
          limit: data.dailyLimit,
          hourlyUsed: data.hourly[d.toLowerCase()] || 0,
          hourlyLimit: data.hourlyLimit,
        };
      }
      setDomainQuotas(q);
      setQuotasLoaded(true);
    } catch { /* ignore */ }
  }, []);

  const loadTagQuota = useCallback(async () => {
    try {
      const res = await fetch(`${WORKER_URL}/api/tag-quota?label=${encodeURIComponent(tag)}`);
      if (res.ok) setTagQuota(await res.json());
    } catch { /* ignore */ }
  }, [tag]);

  // Initialize domain pool from localStorage once allDomains is known
  useEffect(() => {
    if (allDomains.length === 0 || poolReady) return;
    try {
      const stored = localStorage.getItem(`domainPool_${tag}`);
      if (stored) {
        const parsed = JSON.parse(stored) as string[];
        // Keep only domains that still exist; always add newly seen domains as enabled
        const storedSet = new Set(parsed);
        const merged = new Set([
          ...parsed.filter(d => allDomains.includes(d)),
          ...allDomains.filter(d => !storedSet.has(d)), // newly added domains default to ON
        ]);
        setEnabledDomains(merged);
      } else {
        setEnabledDomains(new Set(allDomains));
      }
    } catch {
      setEnabledDomains(new Set(allDomains));
    }
    setPoolReady(true);
    loadDomainQuotas(allDomains);
    loadTagQuota();
  }, [allDomains, tag, poolReady, loadDomainQuotas, loadTagQuota]);

  const toggleDomain = (d: string) => {
    setEnabledDomains(prev => {
      const next = new Set(prev);
      if (next.has(d)) {
        if (next.size <= 1) return prev; // must keep at least one
        next.delete(d);
      } else {
        next.add(d);
      }
      localStorage.setItem(`domainPool_${tag}`, JSON.stringify([...next]));
      return next;
    });
  };

  const generate = async () => {
    const domainQuotaActive = quotaScope !== "tag";
    const tagQuotaActive = quotaScope !== "domain";
    if (tagQuotaActive && tagQuota && tagQuota.remaining <= 0) {
      showToast(`⚠️ ${tag} 今日额度已满（${tagQuota.limit}/天）`);
      return;
    }
    const currentPoolDomains = allDomains.filter(d => enabledDomains.has(d));
    const allFull = domainQuotaActive && currentPoolDomains
      .every(d => {
        const q = domainQuotas[d.toLowerCase()];
        return q && (q.used >= q.limit || q.hourlyUsed >= q.hourlyLimit);
      });
    if (allFull && currentPoolDomains.length > 0) {
      showToast("所有域名今日/本时配额已用完，请稍后再试");
      return;
    }

    // Pick randomly from enabled + quota-available domains
    const available = allDomains.filter(d => {
      if (!enabledDomains.has(d)) return false;
      if (!domainQuotaActive) return true;
      const q = domainQuotas[d];
      if (!q) return false;
      return q.used < q.limit && q.hourlyUsed < q.hourlyLimit;
    });
    if (available.length === 0) {
      const anyDailyLeft = allDomains.some(d => {
        if (!enabledDomains.has(d)) return false;
        const q = domainQuotas[d]; return !q || q.used < q.limit;
      });
      const hourlyLimit = Math.max(...allDomains.map(d => domainQuotas[d]?.hourlyLimit || 0), 10);
      showToast(anyDailyLeft ? `⚠️ 本小时配额已满（每域名每小时最多${hourlyLimit}个）` : "⚠️ 所选域名今日配额已满");
      return;
    }
    for (let attempt = 0; attempt < 10; attempt++) {
      const picked = available[Math.floor(Math.random() * available.length)];
      const addr = `${generateNamePrefix()}@${picked}`;

      // Pre-save to DB as unconfirmed (confirmed=0) so worker knows the tag when email arrives.
      // Quota is NOT consumed here — only when the first email arrives.
      try {
        const res = await fetch(`${WORKER_URL}/api/passwords`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "Authorization": `Bearer ${adminToken}` },
          body: JSON.stringify({ address: addr, password: generatePassword(), label: tag }),
        });
        if (res.status === 409) continue;
        if (!res.ok) {
          showToast("❌ 生成失败，请重试");
          return;
        }
        setGenerated(addr);
        loadDomainQuotas(allDomains);
        copy(addr);
        return;
      } catch {
        showToast("❌ 生成失败，请检查网络");
        return;
      }
    }

    showToast("⚠️ 邮箱名重复，请再试一次");
  };

  const domainQuotaActive = quotaScope !== "tag";
  const tagQuotaActive = quotaScope !== "domain";
  const tagFull = tagQuotaActive && !!tagQuota && tagQuota.remaining <= 0;
  const allDomainsFull = domainQuotaActive && quotasLoaded && allDomains.length > 0 && allDomains
    .filter(d => enabledDomains.has(d))
    .every(d => { const q = domainQuotas[d]; return !q || q.used >= q.limit || q.hourlyUsed >= q.hourlyLimit; });
  const disabled = !poolReady || !quotasLoaded || allDomainsFull || tagFull || !!sseDisabled;

  return (
    <div className="card mb-4" style={{ borderLeft: "3px solid #4caf50" }}>
      {toast && <div className="toast">{toast}</div>}
      <div className="flex items-center justify-between mb-2">
        <div className="text-sm font-semibold" style={{ color: "var(--primary)" }}>📧 生成新邮箱</div>
        {tagQuota && (
          <div className="text-xs text-gray-500 flex items-center gap-1">
            今日已收
            <span className={`font-medium ${tagQuota.remaining <= 5 ? "text-red-500" : "text-gray-600"}`}>
              {tagQuota.used}/{tagQuota.limit}
            </span>
            <span className="text-gray-400">（美东23:30重置）</span>
          </div>
        )}
      </div>

      <div className="flex items-center gap-2 flex-wrap mb-3">
        <button
          onClick={generate}
          disabled={disabled}
          className="px-4 py-2 rounded-xl text-sm font-medium text-white flex-1"
          style={{
            background: disabled ? "#ccc" : "var(--primary)",
            cursor: disabled ? "not-allowed" : "pointer",
            whiteSpace: "nowrap",
          }}
        >
          {!quotasLoaded ? "⏳ 加载中..." : sseDisabled ? "⚠️ 连接断开中" : tagFull ? "标签今日配额已满" : allDomainsFull ? "域名配额已满" : "🎲 随机生成"}
        </button>
        <button
          onClick={() => { loadDomainQuotas(allDomains); loadTagQuota(); }}
          className="text-xs text-gray-400 hover:text-gray-600"
          title="刷新配额"
        >🔄</button>
      </div>

      {generated && (
        <div className="mb-3 flex items-center gap-2">
          <span className="font-mono text-sm flex-1 truncate" style={{ color: "var(--primary-dark)" }}>
            {generated}
          </span>
          <button
            onClick={() => copy(generated)}
            className="text-xs px-3 py-1 rounded-lg shrink-0"
            style={{ background: "var(--primary)", color: "white" }}
          >
            📋 复制
          </button>
        </div>
      )}

      {/* Domain pool selector */}
      <div>
        <button
          onClick={() => setPoolOpen(o => !o)}
          className="text-xs text-gray-400 hover:text-gray-600 flex items-center gap-1"
        >
          {poolOpen ? "▲" : "▶"} 随机域名池设置 ({enabledDomains.size}/{allDomains.length} 已选)
        </button>
        {poolOpen && (
          <div className="mt-2 space-y-1">
            {allDomains.map(d => {
              const q = domainQuotas[d];
              const dailyRem = q ? q.limit - q.used : null;
              const hourlyRem = q ? q.hourlyLimit - q.hourlyUsed : null;
              const full = domainQuotaActive && ((dailyRem !== null && dailyRem <= 0) || (hourlyRem !== null && hourlyRem <= 0));
              return (
                <label key={d} className="flex items-center gap-2 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={enabledDomains.has(d)}
                    onChange={() => toggleDomain(d)}
                    className="accent-green-500"
                  />
                  <span className={`text-xs font-mono ${full ? "text-gray-400 line-through" : "text-gray-700"}`}>
                    {d}
                  </span>
                  {!quotasLoaded ? (
                    <span className="text-xs text-gray-300">···</span>
                  ) : !domainQuotaActive ? (
                    <span className="text-xs text-gray-400">域名配额不限制</span>
                  ) : q ? (
                    <span className="text-xs text-gray-400">
                      今日剩 {dailyRem}/{q.limit} · 本时剩 {hourlyRem}/{q.hourlyLimit}
                    </span>
                  ) : null}
                </label>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}

// ── EmailPanel (single address inbox) ──────────────────────────────────────
function EmailPanel({ address, adminToken, onClose }: { address: string; adminToken: string; onClose: () => void }) {
  const [emails, setEmails] = useState<Email[]>([]);
  const [loading, setLoading] = useState(true);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [contentExpanded, setContentExpanded] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const showToast = (msg: string) => { setToast(msg); setTimeout(() => setToast(null), 2000); };
  const copy = async (text: string, label = "已复制") => {
    try { await navigator.clipboard.writeText(text); showToast(`✅ ${label}`); }
    catch { showToast("❌ 复制失败"); }
  };

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch(`${WORKER_URL}/api/emails?address=${encodeURIComponent(address)}`, {
        headers: { "Authorization": `Bearer ${adminToken}` },
      });
      if (res.ok) {
        const d = await res.json();
        const list = d.emails || [];
        setEmails(list);
        if (list.length > 0) setExpanded(list[0].id);
      }
    } finally { setLoading(false); }
  }, [address, adminToken]);

  useEffect(() => { load(); }, [load]);

  // 展开 10s 后开始每 5s 刷新，共刷 6 次（30s）后停止
  const loadRef = useRef(load);
  useEffect(() => { loadRef.current = load; }, [load]);
  useEffect(() => {
    let interval: ReturnType<typeof setInterval> | null = null;
    const startTimer = setTimeout(() => {
      let count = 0;
      interval = setInterval(() => {
        loadRef.current();
        count++;
        if (count >= 6) { clearInterval(interval!); interval = null; }
      }, 5000);
    }, 10000);
    return () => {
      clearTimeout(startTimer);
      if (interval) clearInterval(interval);
    };
  }, []);

  return (
    <div className="mt-3 rounded-xl border" style={{ background: "#f8faff", borderColor: "var(--primary-light)" }}>
      {toast && <div className="toast">{toast}</div>}
      <div className="flex items-center justify-between px-3 py-2 border-b" style={{ borderColor: "var(--primary-light)" }}>
        <span className="text-xs font-semibold" style={{ color: "var(--primary)" }}>📬 收件箱</span>
        <div className="flex gap-2">
          <button onClick={load} className="text-xs text-gray-400 hover:text-gray-600">🔄</button>
          <button onClick={onClose} className="text-xs text-gray-400 hover:text-gray-600">✕</button>
        </div>
      </div>

      {loading && <p className="text-center text-gray-400 py-4 text-sm">加载中...</p>}
      {!loading && emails.length === 0 && <p className="text-center text-gray-400 py-4 text-sm">暂无邮件</p>}

      {emails.map((email) => {
        const isOpen = expanded === email.id;
        const links = extractLinks(email.html || "", email.text || "");
        const verificationCode = extractVerificationCode(email.html || "", email.text || "", email.subject || "");
        return (
          <div key={email.id} className="border-b last:border-b-0" style={{ borderColor: "var(--primary-light)" }}>
            <div className="flex items-center gap-2 px-3 py-2 cursor-pointer hover:bg-white transition-colors"
              onClick={() => setExpanded(isOpen ? null : email.id)}>
              <span className="text-xs">{isOpen ? "▼" : "▶"}</span>
              <div className="flex-1 min-w-0">
                <div className="text-xs font-semibold truncate text-gray-700">{email.subject || "(无主题)"}</div>
                <div className="text-xs text-gray-400 truncate">{email.from} · {formatTime(email.timestamp)}</div>
              </div>
            </div>
            {isOpen && (
              <div className="px-3 pb-3">
                {verificationCode && (
                  <div className="mb-2 flex items-center gap-2 rounded-lg px-2 py-2"
                    style={{ background: "var(--primary-light)", color: "var(--primary-dark)" }}>
                    <span className="text-xs font-semibold shrink-0">验证码</span>
                    <span className="font-mono text-sm font-bold tracking-wider flex-1">{verificationCode}</span>
                    <button
                      onClick={() => copy(verificationCode, "验证码已复制")}
                      className="text-xs px-2 py-1 rounded shrink-0 font-medium"
                      style={{ background: "var(--primary)", color: "white" }}>
                      复制验证码
                    </button>
                  </div>
                )}
                <button
                  onClick={() => setContentExpanded(contentExpanded === email.id ? null : email.id)}
                  className="text-xs px-2 py-1 rounded transition-colors"
                  style={{ background: "var(--primary-light)", color: "var(--primary-dark)" }}>
                  {contentExpanded === email.id ? "▲ 收起邮件原文" : "▼ 查看邮件原文"}
                </button>
                {contentExpanded === email.id && (
                  <div className="mt-2 rounded border overflow-hidden" style={{ borderColor: "var(--primary-light)" }}>
                    {email.html ? (
                      <iframe
                        srcDoc={email.html}
                        sandbox=""
                        className="w-full border-0"
                        style={{ minHeight: "200px", maxHeight: "500px" }}
                        onLoad={(e) => {
                          const f = e.target as HTMLIFrameElement;
                          if (f.contentDocument) f.style.height = Math.min(f.contentDocument.body.scrollHeight + 20, 500) + "px";
                        }}
                      />
                    ) : email.text ? (
                      <div className="text-xs text-gray-600 whitespace-pre-wrap p-3 max-h-96 overflow-y-auto bg-gray-50">
                        {email.text}
                      </div>
                    ) : (
                      <div className="text-xs text-gray-400 p-3">无邮件内容</div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

// ── SearchInboxPanel (look up any address under a registered domain) ───────
function SearchInboxPanel({ allDomains, adminToken }: { allDomains: string[]; adminToken: string }) {
  const [prefix, setPrefix] = useState("");
  const [domain, setDomain] = useState("");
  const [activeAddress, setActiveAddress] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!domain && allDomains.length > 0) setDomain(allDomains[0]);
  }, [allDomains, domain]);

  const submit = () => {
    setError(null);
    const raw = prefix.trim().toLowerCase();
    if (!raw) { setError("请输入邮箱名"); return; }
    let address: string;
    if (raw.includes("@")) {
      const [name, dom] = raw.split("@");
      if (!name || !dom) { setError("邮箱格式不正确"); return; }
      if (!allDomains.includes(dom)) { setError(`域名 @${dom} 未在系统中注册`); return; }
      address = `${name}@${dom}`;
    } else {
      if (!domain) { setError("请选择域名"); return; }
      address = `${raw}@${domain}`;
    }
    if (!/^[a-z0-9._-]+@/.test(address)) { setError("邮箱名只能包含字母、数字和 . _ -"); return; }
    setActiveAddress(address);
  };

  return (
    <div className="top-search">
      <div className="top-search-row">
        <input
          type="text"
          value={prefix}
          onChange={e => setPrefix(e.target.value)}
          onKeyDown={e => e.key === "Enter" && submit()}
          placeholder="查询邮箱收信"
          className="top-search-input"
        />
        <select
          value={domain}
          onChange={e => setDomain(e.target.value)}
          disabled={prefix.includes("@")}
          className="top-search-domain">
          {allDomains.map(d => <option key={d} value={d}>{d}</option>)}
        </select>
        <button onClick={submit} className="top-search-button" title="查看收件箱">查</button>
      </div>
      {error && <p className="top-search-error">{error}</p>}
      {activeAddress && (
        <div className="top-search-popover">
          <EmailPanel key={activeAddress} address={activeAddress} adminToken={adminToken}
            onClose={() => setActiveAddress(null)} />
        </div>
      )}
    </div>
  );
}

const IDLE_TIMEOUT_MS = 2 * 60 * 1000;

// ── TagEmailsPanel (all emails for all addresses under a tag) ───────────────
interface TagEmailMeta { id: string; to: string; from: string; subject: string; timestamp: number; toAddress: string; activationLink: string | null; }

type ConnState = "connecting" | "connected" | "reconnecting" | "sleeping";

function TagEmailsPanel({ tag, adminToken, allMode = false, onConnStateChange }: { tag: string; adminToken: string; allMode?: boolean; onConnStateChange?: (state: ConnState) => void }) {
  const [allEmails, setAllEmails] = useState<TagEmailMeta[]>([]);
  const [connState, setConnState] = useState<ConnState>("connecting");
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [open, setOpen] = useState(true);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [contentExpandedId, setContentExpandedId] = useState<string | null>(null);
  const [emailDetail, setEmailDetail] = useState<Record<string, { html: string; text: string }>>({});
  const [detailLoading, setDetailLoading] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [wakeTrigger, setWakeTrigger] = useState(0);
  const [searchQuery, setSearchQuery] = useState("");
  const [categoryFilter, setCategoryFilter] = useState<MailCategory>("all");
  const [usedIds, setUsedIds] = useState<Set<string>>(() => {
    if (typeof window === "undefined") return new Set();
    try {
      const s = localStorage.getItem("usedEmailIds");
      return new Set(s ? JSON.parse(s) as string[] : []);
    } catch { return new Set(); }
  });
  const [seenIds, setSeenIds] = useState<Set<string>>(() => {
    if (typeof window === "undefined") return new Set();
    try {
      const s = localStorage.getItem("seenEmailIds");
      return new Set(s ? JSON.parse(s) as string[] : []);
    } catch { return new Set(); }
  });

  const lastTsRef = useRef(Date.now());
  const esRef = useRef<EventSource | null>(null);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const cancelledRef = useRef(false);
  const connStateRef = useRef<ConnState>("connecting");
  const lastActivityRef = useRef(Date.now());
  const onConnStateChangeRef = useRef(onConnStateChange);
  useEffect(() => { onConnStateChangeRef.current = onConnStateChange; }, [onConnStateChange]);
  useEffect(() => { connStateRef.current = connState; }, [connState]);

  useEffect(() => {
    if (connState === "connecting") return;
    onConnStateChangeRef.current?.(connState);
  }, [connState]);

  // Track user activity
  useEffect(() => {
    const reset = () => { lastActivityRef.current = Date.now(); };
    window.addEventListener("mousemove", reset, { passive: true });
    window.addEventListener("click", reset, { passive: true });
    window.addEventListener("keydown", reset, { passive: true });
    window.addEventListener("scroll", reset, { passive: true });
    return () => {
      window.removeEventListener("mousemove", reset);
      window.removeEventListener("click", reset);
      window.removeEventListener("keydown", reset);
      window.removeEventListener("scroll", reset);
    };
  }, []);

  // Idle check — single interval for component lifetime
  useEffect(() => {
    const interval = setInterval(() => {
      if (connStateRef.current !== "connected") return;
      if (Date.now() - lastActivityRef.current > IDLE_TIMEOUT_MS) {
        cancelledRef.current = true;
        esRef.current?.close();
        esRef.current = null;
        if (reconnectTimerRef.current) { clearTimeout(reconnectTimerRef.current); reconnectTimerRef.current = null; }
        setConnState("sleeping");
      }
    }, 30_000);
    return () => clearInterval(interval);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const wakeUp = useCallback(() => {
    lastActivityRef.current = Date.now();
    setConnState("connecting");
    setWakeTrigger(t => t + 1);
  }, []);

  const showToast = (msg: string) => { setToast(msg); setTimeout(() => setToast(null), 2000); };
  const copy = async (text: string, label = "已复制") => {
    try { await navigator.clipboard.writeText(text); showToast(`✅ ${label}`); }
    catch { showToast("❌ 复制失败"); }
  };

  const markUsed = useCallback((id: string) => {
    setUsedIds(prev => {
      const next = new Set(prev);
      next.add(id);
      try { localStorage.setItem("usedEmailIds", JSON.stringify([...next])); } catch {}
      return next;
    });
    setSeenIds(prev => {
      const next = new Set(prev);
      next.add(id);
      try { localStorage.setItem("seenEmailIds", JSON.stringify([...next])); } catch {}
      return next;
    });
  }, []);

  const markSeen = useCallback((ids: string | string[]) => {
    const list = Array.isArray(ids) ? ids : [ids];
    if (list.length === 0) return;
    setSeenIds(prev => {
      const next = new Set(prev);
      let changed = false;
      for (const id of list) {
        if (!next.has(id)) {
          next.add(id);
          changed = true;
        }
      }
      if (changed) {
        try { localStorage.setItem("seenEmailIds", JSON.stringify([...next])); } catch {}
      }
      return changed ? next : prev;
    });
  }, []);

  const categoryCounts = useMemo(() => {
    return allEmails.reduce((counts, email) => {
      const category = classifyEmail(email);
      counts.all += 1;
      counts[category] += 1;
      return counts;
    }, { all: 0, verification: 0, ads: 0, other: 0 } as Record<MailCategory, number>);
  }, [allEmails]);

  const filteredEmails = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return allEmails.filter((email) => {
      if (categoryFilter !== "all" && classifyEmail(email) !== categoryFilter) return false;
      if (!q) return true;
      return email.toAddress.toLowerCase().includes(q) ||
        email.to.toLowerCase().includes(q) ||
        email.from.toLowerCase().includes(q) ||
        (email.subject || "").toLowerCase().includes(q);
    });
  }, [allEmails, categoryFilter, searchQuery]);

  const loadDetail = useCallback(async (id: string) => {
    if (emailDetail[id]) return;
    setDetailLoading(id);
    try {
      const res = await fetch(`${WORKER_URL}/api/email-detail?id=${encodeURIComponent(id)}`, {
        headers: { "Authorization": `Bearer ${adminToken}` },
      });
      if (!res.ok) return;
      const d = await res.json() as { email: { html: string; text: string } };
      setEmailDetail(prev => ({ ...prev, [id]: { html: d.email.html || "", text: d.email.text || "" } }));
    } finally { setDetailLoading(null); }
  }, [adminToken, emailDetail]);

  const getEmailDetail = useCallback(async (id: string): Promise<{ html: string; text: string } | null> => {
    if (emailDetail[id]) return emailDetail[id];
    setDetailLoading(id);
    try {
      const res = await fetch(`${WORKER_URL}/api/email-detail?id=${encodeURIComponent(id)}`, {
        headers: { "Authorization": `Bearer ${adminToken}` },
      });
      if (!res.ok) return null;
      const d = await res.json() as { email: { html: string; text: string } };
      const detail = { html: d.email.html || "", text: d.email.text || "" };
      setEmailDetail(prev => ({ ...prev, [id]: detail }));
      return detail;
    } finally { setDetailLoading(null); }
  }, [adminToken, emailDetail]);

  const copyVerificationCode = useCallback(async (email: TagEmailMeta) => {
    const detail = await getEmailDetail(email.id);
    if (!detail) {
      showToast("Verification code or link not found");
      return;
    }

    const code = extractVerificationCode(detail.html, detail.text, email.subject || "");
    if (code) {
      await copy(code, "Verification code copied");
      markUsed(email.id);
      return;
    }

    const link = extractVerificationLink(detail.html, detail.text, email.activationLink);
    if (link) {
      await copy(link, "Verification link copied");
      markUsed(email.id);
      return;
    }

    showToast("Verification code or link not found");
  }, [copy, getEmailDetail, markUsed]);

  const copyVerificationLink = useCallback(async (email: TagEmailMeta) => {
    if (email.activationLink) {
      await copy(email.activationLink, "Verification link copied");
      markUsed(email.id);
      return;
    }

    const detail = await getEmailDetail(email.id);
    const link = detail ? extractVerificationLink(detail.html, detail.text, email.activationLink) : null;
    if (!link) {
      showToast("Verification link not found");
      return;
    }

    await copy(link, "Verification link copied");
    markUsed(email.id);
  }, [copy, getEmailDetail, markUsed]);

  const fetchEmailList = useCallback(async () => {
    const url = allMode
      ? `${WORKER_URL}/api/all-emails`
      : `${WORKER_URL}/api/tag-emails?tag=${encodeURIComponent(tag)}`;
    const init: RequestInit = { cache: "no-store" };
    init.headers = { "Authorization": `Bearer ${adminToken}` };
    const res = await fetch(url, init);
    if (!res.ok) return null;
    return await res.json() as { emails: Array<{ id: string; to: string; from: string; subject: string; timestamp: number; activationLink: string | null }> };
  }, [adminToken, allMode, tag]);

  const manualRefresh = useCallback(async () => {
    try {
      const d = await fetchEmailList();
      if (!d) return;
      const emails = (d.emails || []).map(e => ({ ...e, toAddress: e.to }));
      setAllEmails(emails);
      setLastUpdated(new Date());
      if (emails.length > 0) {
        const maxTs = Math.max(...emails.map(e => e.timestamp));
        if (maxTs > lastTsRef.current) lastTsRef.current = maxTs;
      }
    } catch {}
  }, [fetchEmailList]);

  // SSE setup: initial fetch to get existing emails, then persistent push connection
  // wakeTrigger increments on manual wake-up to re-run this effect
  useEffect(() => {
    cancelledRef.current = false;
    lastTsRef.current = Date.now();

    if (allMode) {
      fetchEmailList()
        .then((d) => {
          if (cancelledRef.current || !d) return;
          const emails = (d.emails || []).map(e => ({ ...e, toAddress: e.to }));
          setAllEmails(emails);
          markSeen(emails.map(email => email.id));
          setLastUpdated(new Date());
          setConnState("connected");
        })
        .catch(() => { if (!cancelledRef.current) setConnState("connected"); });

      return () => {
        cancelledRef.current = true;
      };
    }

    const connect = () => {
      if (cancelledRef.current) return;
      const es = new EventSource(`${WORKER_URL}/api/stream?tag=${encodeURIComponent(tag)}&since=${lastTsRef.current}&token=${encodeURIComponent(adminToken)}`);
      esRef.current = es;

      es.onopen = () => {
        if (!cancelledRef.current) setConnState("connected");
      };

      es.onmessage = (event) => {
        if (cancelledRef.current) return;
        try {
          const data = JSON.parse(event.data) as { type: string; email?: { id: string; to: string; from: string; subject: string; timestamp: number; activationLink: string | null } };
          if (data.type === "email" && data.email) {
            const email: TagEmailMeta = { ...data.email, toAddress: data.email.to };
            setAllEmails(prev => prev.find(e => e.id === email.id) ? prev : [email, ...prev]);
            if (data.email.timestamp > lastTsRef.current) lastTsRef.current = data.email.timestamp;
            setLastUpdated(new Date());
          } else if (data.type === "ping" || data.type === "connected") {
            setLastUpdated(new Date());
          }
        } catch {}
      };

      es.onerror = () => {
        if (cancelledRef.current) return;
        setConnState("reconnecting");
        es.close();
        esRef.current = null;
        reconnectTimerRef.current = setTimeout(connect, 3000);
      };
    };

    fetchEmailList()
      .then((d) => {
        if (cancelledRef.current) return;
        if (!d) return;
        const emails = (d.emails || []).map(e => ({ ...e, toAddress: e.to }));
        setAllEmails(emails);
        markSeen(emails.map(email => email.id));
        setLastUpdated(new Date());
        if (emails.length > 0) lastTsRef.current = Math.max(...emails.map(e => e.timestamp));
        connect();
      })
      .catch(() => { if (!cancelledRef.current) connect(); });

    return () => {
      cancelledRef.current = true;
      esRef.current?.close();
      esRef.current = null;
      if (reconnectTimerRef.current) clearTimeout(reconnectTimerRef.current);
    };
  }, [allMode, fetchEmailList, tag, wakeTrigger]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <section className="mail-card">
      {toast && <div className="toast">{toast}</div>}

      {connState === "sleeping" && (
        <div className="sleep-banner">
          <span>5 分钟无操作已休眠，新邮件推送已暂停</span>
          <button onClick={wakeUp}>唤醒</button>
        </div>
      )}

      <div className="mail-toolbar">
        <div>
          <h2>{allMode ? "全部收件" : `-${tag} 收件`} <span className="badge">{searchQuery.trim() ? `${filteredEmails.length}/${allEmails.length}` : allEmails.length}</span></h2>
          <p>
            {allMode
              ? "已加载"
              : connState === "connected"
              ? "实时监听中"
              : connState === "sleeping"
              ? "已休眠"
              : "重连中"}
            {lastUpdated && ` · ${lastUpdated.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", second: "2-digit" })}`}
          </p>
        </div>
        <div className="mail-toolbar-actions">
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="搜索邮件、发件人或主题"
          />
          {searchQuery && <button onClick={() => setSearchQuery("")}>清空</button>}
          <button onClick={manualRefresh} title="立即刷新">刷新</button>
          <button onClick={() => setOpen(o => !o)}>{open ? "收起" : "展开"}</button>
        </div>
      </div>

      {open && (
        <div className="mail-reader-layout">
          <nav className="mail-list">
            <div className="mail-categories">
              {([
                ["all", "全部"],
                ["verification", "验证码"],
                ["ads", "广告"],
                ["other", "其他"],
              ] as Array<[MailCategory, string]>).map(([key, label]) => (
                <button
                  key={key}
                  className={categoryFilter === key ? "is-active" : ""}
                  onClick={() => { setCategoryFilter(key); setContentExpandedId(null); }}
                >
                  <span>{label}</span>
                  <strong>{categoryCounts[key]}</strong>
                </button>
              ))}
            </div>
          </nav>

          <div className="mail-detail mail-result-list">
            {allEmails.length === 0 && (
              <div className="empty-state">
                <p>
                  {connState === "connecting" ? "连接中..."
                    : connState === "sleeping" ? "已休眠，点击唤醒后继续接收"
                    : allMode ? "暂无邮件" : "暂无邮件，实时等待中..."}
                </p>
              </div>
            )}
            {allEmails.length > 0 && filteredEmails.length === 0 && (
              <div className="empty-state"><p>没有匹配的邮件</p></div>
            )}

            {filteredEmails.map((email) => {
              const detail = emailDetail[email.id];
              const isUsed = usedIds.has(email.id);
              const isNew = !seenIds.has(email.id);
              const category = classifyEmail(email);
              const code = detail ? extractVerificationCode(detail.html, detail.text, email.subject || "") : null;
              const verificationLink = detail ? extractVerificationLink(detail.html, detail.text, email.activationLink) : email.activationLink;
              const canCopyLink = Boolean(verificationLink) || isLinkVerificationEmail(email);
              const isFullOpen = contentExpandedId === email.id;
              return (
                <article key={email.id} className={`mail-result-row ${isUsed ? "is-used" : ""} ${isNew ? "is-new" : ""}`}>
                  <div className="mail-result-main">
                    <div className="mail-result-text">
                      <div className="mail-list-subject">
                        {email.subject || "(无主题)"}
                        {isNew && <span className="new-badge">NEW</span>}
                        {category === "verification" && <span>验证码</span>}
                        {category === "ads" && <span>广告</span>}
                        {category === "other" && <span>其他</span>}
                        {isUsed && <span>已使用</span>}
                      </div>
                      <div className="mail-list-meta">{email.from} · {email.toAddress} · {formatTime(email.timestamp)}</div>
                      {code && <div className="mail-inline-code">验证码：<strong>{code}</strong></div>}                      {!code && verificationLink && <div className="mail-inline-code">验证链接：<strong>已识别</strong></div>}
                    </div>
                    <div className="mail-item-actions">
                      <button onClick={() => copyVerificationCode(email)}>复制</button>
                      {canCopyLink && (
                        <button onClick={() => copyVerificationLink(email)}>
                          复制链接
                        </button>
                      )}
                      <button onClick={() => {
                        const next = isFullOpen ? null : email.id;
                        setContentExpandedId(next);
                        if (next) {
                          markSeen(email.id);
                          loadDetail(email.id);
                        }
                      }}>
                        {isFullOpen ? "收起全文" : "查看全文"}
                      </button>
                    </div>
                  </div>

                  {detailLoading === email.id && <p className="mail-loading">加载中...</p>}

                  {isFullOpen && detail && (
                    <div className="mail-content">
                      {detail.html ? (
                        <iframe
                          srcDoc={detail.html}
                          sandbox=""
                          className="w-full border-0"
                          onLoad={(e) => {
                            const f = e.target as HTMLIFrameElement;
                            if (f.contentDocument) f.style.height = Math.min(f.contentDocument.body.scrollHeight + 24, 640) + "px";
                          }}
                        />
                      ) : detail.text ? (
                        <pre>{detail.text}</pre>
                      ) : (
                        <div className="empty-state"><p>无邮件内容</p></div>
                      )}
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        </div>
      )}
    </section>
  );

}

// ── Main Page ───────────────────────────────────────────────────────────────
export default function Home() {
  const [adminToken,    setAdminToken]    = useState("");
  const [tokenInput,    setTokenInput]    = useState("");
  const [loginError,    setLoginError]    = useState("");
  const [tagRules,   setTagRules]   = useState<TagRule[]>([]);
  const [allDomains, setAllDomains] = useState<string[]>([]);
  const [activeTag,  setActiveTag]  = useState<string>("all");
  const [entries,    setEntries]    = useState<PwEntry[]>([]);
  const [loading,    setLoading]    = useState(false);
  const [toast,      setToast]      = useState<string | null>(null);
  const [revealed,   setRevealed]   = useState<Record<string, boolean>>({});
  const [expanded,   setExpanded]   = useState<Record<string, boolean>>({});
  const [sseState, setSseState] = useState<ConnState>("connecting");

  useEffect(() => {
    if (activeTag === "all") setSseState("connected");
  }, [activeTag]);

  useEffect(() => {
    const saved = sessionStorage.getItem("accounts_admin_token");
    if (saved) setAdminToken(saved);
  }, []);

  const handleLogin = async () => {
    setLoginError("");
    const res = await fetch(`${WORKER_URL}/api/site-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: tokenInput }),
    });
    if (res.ok) {
      sessionStorage.setItem("accounts_admin_token", tokenInput);
      setAdminToken(tokenInput);
    } else {
      setLoginError("密码错误");
    }
  };

  // Date range filters
  const [startDate, setStartDate] = useState("");
  const [endDate,   setEndDate]   = useState("");
  const [linkDays, setLinkDays] = useState("");
  const [page, setPage] = useState(1);
  const PAGE_SIZE = 20;

  const showToast = (msg: string) => { setToast(msg); setTimeout(() => setToast(null), 2200); };
  const copy = async (text: string, label = "已复制") => {
    try { await navigator.clipboard.writeText(text); showToast(`✅ ${label}`); }
    catch { showToast("❌ 复制失败"); }
  };

  useEffect(() => {
    // Fetch tags and domains in parallel — one time on mount
    Promise.all([
      fetch(`${WORKER_URL}/api/tags`).then(r => r.json()),
      fetch(`${WORKER_URL}/api/config`).then(r => r.json()),
    ]).then(([tagsData, configData]) => {
      setTagRules(tagsData.tagRules || []);
      const all = [
        ...(configData.domains || []),
        ...(configData.forwardDomains || []),
        ...(configData.domainsPool2 || []),
      ];
      setAllDomains([...new Set(all)] as string[]);
    }).catch(() => {});
  }, []);

  const [totalEntries, setTotalEntries] = useState(0);

  const loadEntries = useCallback(async (p = page) => {
    if (!adminToken) return;
    setLoading(true);
    try {
      const params = new URLSearchParams({ page: String(p), limit: String(PAGE_SIZE) });
      if (activeTag !== "all") params.set("tag", activeTag);
      if (startDate) params.set("start", String(new Date(startDate + "T00:00:00").getTime()));
      if (endDate) params.set("end", String(new Date(endDate + "T23:59:59").getTime()));
      if (linkDays) params.set("linkDays", linkDays);
      const res = await fetch(`${WORKER_URL}/api/passwords?${params}`, {
        headers: { "Authorization": `Bearer ${adminToken}` },
      });
      if (res.status === 401) { sessionStorage.removeItem("accounts_admin_token"); setAdminToken(""); return; }
      if (res.ok) {
        const d = await res.json() as { passwords: PwEntry[]; total: number };
        setEntries(d.passwords || []);
        setTotalEntries(d.total || 0);
      }
    } finally { setLoading(false); }
  }, [adminToken, activeTag, startDate, endDate, linkDays, page]);

  useEffect(() => { loadEntries(); }, [loadEntries]);

  // Reset to page 1 when filter/tag changes
  useEffect(() => { setPage(1); }, [activeTag, startDate, endDate, linkDays]);

  // Auto-refresh every 10s when 未收到链接 filter is active
  const loadEntriesRef = useRef(loadEntries);
  useEffect(() => { loadEntriesRef.current = loadEntries; }, [loadEntries]);
  useEffect(() => {
    if (!linkDays) return;
    const id = setInterval(() => { loadEntriesRef.current(); }, 10000);
    return () => clearInterval(id);
  }, [linkDays]);

  const totalPages = Math.max(1, Math.ceil(totalEntries / PAGE_SIZE));

  const tabs = [
    { key: "all", label: "全部" },
    ...tagRules.map((r) => ({
      key: r.tag,
      label: r.label ? `${r.tag} · ${r.label}` : `-${r.tag}`,
    })),
  ];

  const toggleInbox = (address: string) =>
    setExpanded((prev) => ({ ...prev, [address]: !prev[address] }));

  const hasDateFilter = startDate || endDate;
  const hasLinkFilter = !!linkDays;

  if (!adminToken) {
    return (
      <div className="login-screen">
        <div className="card login-card">
          <div className="login-kicker">Temporary Mail</div>
          <h1 className="login-title">临时邮箱接码</h1>
          <div className="login-subtitle">实时接收验证码邮件，自动识别 PixVerse 验证码并一键复制。</div>
          <label className="field-label">访问密码</label>
          <input
            type="password"
            autoComplete="off"
            data-lpignore="true"
            data-1p-ignore="true"
            placeholder="输入访问密码"
            value={tokenInput}
            onChange={e => setTokenInput(e.target.value)}
            onKeyDown={e => e.key === "Enter" && handleLogin()}
            className="w-full px-4 py-3 mb-3 text-sm"
          />
          {loginError && <p className="text-red-500 text-sm mb-3">{loginError}</p>}
          <button onClick={handleLogin} className="btn-primary">进入控制台</button>
        </div>
      </div>
    );
  }

  return (
    <div className="app-shell">
      {toast && <div className="toast">{toast}</div>}
      {activeTag !== "all" && sseState === "reconnecting" && (
        <div className="fixed top-0 left-0 right-0 z-50 text-center py-2.5 text-sm font-medium text-white"
          style={{ background: "#dc2626" }}>
          ⚠️ 连接已断开，正在重连中… 请勿生成新邮箱
        </div>
      )}

      <div className="app-container">
        <div className="top-dock">
          <div className="app-header">
            <div className="brand">
              <div className="brand-mark">邮</div>
              <div>
                <h1 className="brand-title">临时邮箱接码</h1>
                <div className="brand-subtitle">PixVerse 验证码自动识别 · 邮件实时接收</div>
              </div>
            </div>
            <div className="header-actions">
              <SearchInboxPanel allDomains={allDomains} adminToken={adminToken} />
              <a href="/admin" className="admin-link" title="管理后台">⚙️</a>
            </div>
          </div>

          <div className="tag-tabs">
            {tabs.map(({ key, label }) => (
              <button key={key} onClick={() => setActiveTag(key)}
                className="tag-tab"
                style={{
                  background: activeTag === key ? "var(--primary)" : "white",
                  color: activeTag === key ? "white" : "var(--primary)",
                  border: `1px solid ${activeTag === key ? "var(--primary)" : "#e0e0e0"}`,
                }}>
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="workspace-grid">
          <aside className="account-pane">
            {activeTag !== "all" && (
              <GenerateEmailPanel key={`gen-${activeTag}`} tag={activeTag} allDomains={allDomains} adminToken={adminToken} sseDisabled={sseState !== "connected"} />
            )}

            <div className="account-panel">
              <div className="account-panel-head">
                <div>
                  <h2>已保存账号 <span className="badge">{totalEntries}</span></h2>
                  <p>每页 20 条，列表内滚动</p>
                </div>
                <button onClick={() => loadEntries()} className="icon-btn" title="刷新">🔄</button>
              </div>

              <div className="account-filters">
                <input type="date" value={startDate} onChange={e => setStartDate(e.target.value)} />
                <input type="date" value={endDate} onChange={e => setEndDate(e.target.value)} />
                {hasDateFilter && (
                  <button onClick={() => { setStartDate(""); setEndDate(""); }}>清除日期</button>
                )}
                <input
                  type="number"
                  min="1"
                  value={linkDays === "null" ? "" : linkDays}
                  onChange={e => setLinkDays(e.target.value === "null" ? "" : e.target.value)}
                  placeholder="链接超过 N 天"
                />
                {hasLinkFilter && (
                  <button onClick={() => setLinkDays("")}>清除链接筛选</button>
                )}
              </div>

              <div className="account-list">
                {loading && <p className="text-center text-gray-400 py-8">加载中...</p>}

                {!loading && entries.length === 0 && (
                  <div className="empty-state">
                    <p>{totalEntries === 0 ? "暂无记录" : "该时间段内无记录"}</p>
                    {totalEntries === 0 && <p>使用临时邮箱收到邮件后会自动出现在这里</p>}
                  </div>
                )}

                {entries.map((entry) => (
                  <div key={entry.address} className="account-row">
                    <div className="account-row-main">
                      <div className="min-w-0">
                        <div className="account-address">{entry.address}</div>
                        <div className="account-meta">
                          {formatTime(entry.created_at)}
                          {entry.last_link_received_at
                            ? <span> · 收到链接 {formatTime(entry.last_link_received_at)}</span>
                            : <span> · 未收到链接</span>
                          }
                        </div>
                      </div>
                      <div className="account-actions">
                        <button onClick={() => toggleInbox(entry.address)} className="icon-btn" title="查看收件箱"
                          style={{
                            background: expanded[entry.address] ? "var(--primary)" : undefined,
                            color: expanded[entry.address] ? "white" : undefined,
                          }}>📬</button>
                        <button onClick={() => copy(entry.address, "地址已复制")} className="icon-btn" title="复制邮箱地址">📋</button>
                      </div>
                    </div>

                    <div className="account-password">
                      <div className="relative flex-1 min-w-0">
                        <input readOnly type={revealed[entry.address] ? "text" : "password"} value={entry.password}
                          className="email-input w-full font-mono"
                          style={{ textAlign: "left", fontSize: "13px", paddingRight: "72px", cursor: "default" }}
                        />
                        <button
                          onClick={() => setRevealed((r) => ({ ...r, [entry.address]: !r[entry.address] }))}
                          className="absolute right-2 top-1/2 -translate-y-1/2 text-xs px-2 py-1 rounded"
                          style={{ background: "var(--primary-light)", color: "var(--primary-dark)", fontSize: "11px" }}>
                          {revealed[entry.address] ? "隐藏" : "显示"}
                        </button>
                      </div>
                      <button onClick={() => copy(entry.password, "密码已复制")} className="icon-btn shrink-0" title="复制密码">📋</button>
                    </div>

                    {expanded[entry.address] && (
                      <EmailPanel address={entry.address} adminToken={adminToken}
                        onClose={() => setExpanded((p) => ({ ...p, [entry.address]: false }))} />
                    )}
                  </div>
                ))}
              </div>

              {totalPages > 1 && (
                <div className="account-pagination">
                  <button
                    onClick={() => setPage(p => Math.max(1, p - 1))}
                    disabled={page <= 1}
                    className="pager-btn">
                    上一页
                  </button>
                  <span>{page} / {totalPages} · 共 {totalEntries} 条</span>
                  <button
                    onClick={() => setPage(p => Math.min(totalPages, p + 1))}
                    disabled={page >= totalPages}
                    className="pager-btn">
                    下一页
                  </button>
                </div>
              )}
            </div>
          </aside>

          <main className="mail-pane">
            {activeTag === "all" && (
              <TagEmailsPanel key="inbox-all" tag="all" adminToken={adminToken} allMode />
            )}
            {activeTag !== "all" && (
              <TagEmailsPanel key={`inbox-${activeTag}`} tag={activeTag} adminToken={adminToken} onConnStateChange={setSseState} />
            )}
          </main>
        </div>
      </div>
    </div>
  );
}