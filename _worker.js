// MintCrawl — turn any website into clean data.
// Cloudflare Pages worker: REST API (/api/*) + remote MCP server (/mcp).
// Free tier, no key required. Fetches public server-rendered HTML only
// (no headless browser, no anti-bot bypass, no proxy rotation).

const UA = "MintCrawlBot/1.0 (+https://mintcrawl.moinulstudio.xyz; public page extractor)";
const MAX_BYTES = 2 * 1024 * 1024; // 2 MB response cap
const FETCH_TIMEOUT_MS = 9000;
const RATE_LIMIT_PER_MIN = 20; // per IP, best effort (per-isolate memory)
const CRAWL_MAX_PAGES = 50; // hard cap; per-plan cap applied in router
const MAP_MAX_URLS = 500;

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version",
  "Access-Control-Expose-Headers": "Mcp-Session-Id",
};

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS, ...extra },
  });
}
function fail(status, code, message) {
  return json({ success: false, error: { code, message } }, status);
}

// ---------- rate limit (best effort, in-isolate) ----------
const rateBuckets = new Map();
function rateLimited(request, weight = 1) {
  const ip = request.headers.get("CF-Connecting-IP") || request.headers.get("X-Forwarded-For") || "unknown";
  const now = Date.now();
  const bucket = Math.floor(now / 60000);
  const key = ip + ":" + bucket;
  const count = (rateBuckets.get(key) || 0) + weight;
  rateBuckets.set(key, count);
  if (rateBuckets.size > 5000) {
    for (const k of rateBuckets.keys()) if (!k.endsWith(":" + bucket)) rateBuckets.delete(k);
  }
  return count > RATE_LIMIT_PER_MIN;
}

// ---------- SSRF protection ----------
function isPrivateIPv4(ip) {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = p;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 192 && b === 0) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true; // multicast / reserved
  return false;
}
function isPrivateIP(ip) {
  ip = ip.toLowerCase().replace(/^\[|\]$/g, "");
  if (ip.includes(":")) {
    if (ip === "::1" || ip === "::") return true;
    if (ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb")) return true; // fe80::/10
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true; // unique local
    if (ip.startsWith("::ffff:")) return isPrivateIPv4(ip.slice(7));
    if (ip.startsWith("64:ff9b:")) return true;
    return false;
  }
  return isPrivateIPv4(ip);
}

const dnsCache = new Map();
async function hostnameResolvesPrivate(hostname) {
  const cached = dnsCache.get(hostname);
  if (cached && Date.now() - cached.at < 300000) return cached.bad;
  let bad = false;
  try {
    for (const type of ["A", "AAAA"]) {
      const r = await fetch(
        "https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(hostname) + "&type=" + type,
        { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(3000) }
      );
      if (!r.ok) continue;
      const data = await r.json();
      for (const ans of data.Answer || []) {
        if ((ans.type === 1 || ans.type === 28) && isPrivateIP(String(ans.data).trim())) bad = true;
      }
    }
  } catch (_) {
    // DoH check is defense-in-depth; Cloudflare itself blocks Worker
    // fetches to private addresses, so a DoH outage does not open SSRF.
  }
  dnsCache.set(hostname, { bad, at: Date.now() });
  return bad;
}

async function validateUrl(raw) {
  if (!raw || typeof raw !== "string") throw httpError(400, "missing_url", "Provide a 'url' string.");
  let s = raw.trim();
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  let u;
  try { u = new URL(s); } catch (_) { throw httpError(400, "invalid_url", "That does not look like a valid URL."); }
  if (u.protocol !== "http:" && u.protocol !== "https:")
    throw httpError(400, "blocked_scheme", "Only http:// and https:// URLs are allowed.");
  if (u.username || u.password)
    throw httpError(400, "blocked_credentials", "URLs with embedded credentials are not allowed.");
  if (u.port && u.port !== "80" && u.port !== "443")
    throw httpError(400, "blocked_port", "Only standard ports (80/443) are allowed.");
  const host = u.hostname.toLowerCase();
  if (
    host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") ||
    host.endsWith(".internal") || host === "metadata.google.internal" || !host.includes(".")
  ) throw httpError(400, "blocked_host", "That host is not a public website.");
  if (/^[\d.]+$/.test(host) || host.includes(":")) {
    if (isPrivateIP(host)) throw httpError(400, "blocked_host", "Private or reserved IP addresses are blocked.");
  } else if (await hostnameResolvesPrivate(host)) {
    throw httpError(400, "blocked_host", "That hostname resolves to a private address and is blocked.");
  }
  u.hash = "";
  return u;
}
function httpError(status, code, message) {
  const e = new Error(message); e.status = status; e.code = code; return e;
}

// ---------- safe fetch: redirects re-validated, size + time capped ----------
async function safeFetch(url, { timeout = FETCH_TIMEOUT_MS, maxBytes = MAX_BYTES, accept = "text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.5" } = {}) {
  let current = url;
  for (let hop = 0; hop <= 5; hop++) {
    let res;
    try {
      res = await fetch(current.toString(), {
        redirect: "manual",
        headers: { "User-Agent": UA, Accept: accept, "Accept-Language": "en,*;q=0.5" },
        signal: AbortSignal.timeout(timeout),
      });
    } catch (e) {
      if (e.name === "TimeoutError" || e.name === "AbortError")
        throw httpError(504, "upstream_timeout", "The site took too long to answer. Try again in a moment.");
      throw httpError(502, "upstream_unreachable", "MintCrawl could not reach that site. Check the URL and try again.");
    }
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get("location");
      if (!loc) throw httpError(502, "bad_redirect", "The site redirected without a destination.");
      current = await validateUrl(new URL(loc, current).toString());
      continue;
    }
    const type = (res.headers.get("content-type") || "").toLowerCase();
    const body = await readCapped(res, maxBytes);
    return { status: res.status, finalUrl: current.toString(), contentType: type, body, headers: res.headers };
  }
  throw httpError(502, "too_many_redirects", "The site redirected too many times.");
}
async function readCapped(res, maxBytes) {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) { try { await reader.cancel(); } catch (_) {} break; }
    chunks.push(value);
  }
  const buf = new Uint8Array(Math.min(total, maxBytes));
  let off = 0;
  for (const c of chunks) { buf.set(c.subarray(0, buf.length - off), off); off += c.length; if (off >= buf.length) break; }
  return new TextDecoder("utf-8", { fatal: false }).decode(buf);
}
function assertHtml(r) {
  if (r.status >= 400) throw httpError(502, "upstream_error", "The site answered HTTP " + r.status + ".");
  if (r.contentType && !/(text\/html|application\/xhtml|text\/plain)/.test(r.contentType))
    throw httpError(415, "not_html", "That URL returned '" + r.contentType.split(";")[0] + "', not a web page.");
  if (!r.body || r.body.trim().length < 20)
    throw httpError(502, "empty_page", "The page returned almost no content. It may need JavaScript to render.");
}

// ---------- robots.txt ----------
const robotsCache = new Map();
async function getRobots(origin) {
  const cached = robotsCache.get(origin);
  if (cached && Date.now() - cached.at < 600000) return cached.rules;
  let rules = { groups: [], sitemaps: [] };
  try {
    const r = await safeFetch(new URL("/robots.txt", origin), { timeout: 4000, maxBytes: 512 * 1024, accept: "text/plain" });
    if (r.status === 200) rules = parseRobots(r.body);
  } catch (_) { /* no robots.txt = allowed */ }
  robotsCache.set(origin, { rules, at: Date.now() });
  return rules;
}
function parseRobots(text) {
  const groups = []; const sitemaps = [];
  let cur = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const idx = line.indexOf(":");
    if (idx < 0) continue;
    const field = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    if (field === "sitemap") { sitemaps.push(value); continue; }
    if (field === "user-agent") {
      if (!cur || cur.rules.length) { cur = { agents: [], rules: [] }; groups.push(cur); }
      cur.agents.push(value.toLowerCase());
    } else if ((field === "disallow" || field === "allow") && cur) {
      cur.rules.push({ type: field, path: value });
    }
  }
  return { groups, sitemaps };
}
function robotsAllows(rules, pathname) {
  let group = rules.groups.find((g) => g.agents.some((a) => a.includes("mintcrawl")));
  if (!group) group = rules.groups.find((g) => g.agents.includes("*"));
  if (!group) return true;
  let best = null;
  for (const rule of group.rules) {
    if (!rule.path) continue;
    const pattern = rule.path.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\\\$$/, "$");
    let re;
    try { re = new RegExp("^" + pattern); } catch (_) { continue; }
    if (re.test(pathname) && (!best || rule.path.length > best.path.length)) best = rule;
  }
  return !best || best.type === "allow";
}

// ---------- HTML -> clean Markdown ----------
const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", copy: "©", reg: "®", trade: "™", hellip: "…", mdash: "—", ndash: "–", lsquo: "‘", rsquo: "’", ldquo: "“", rdquo: "”", laquo: "«", raquo: "»", middot: "·", bull: "•", deg: "°", times: "×", divide: "÷", plusmn: "±", euro: "€", pound: "£", yen: "¥", cent: "¢", sect: "§", para: "¶" };
function decodeEntities(s) {
  return s
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => safeCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => safeCodePoint(parseInt(d, 10)))
    .replace(/&([a-zA-Z]+);/g, (m, name) => ENTITIES[name] || m);
}
function safeCodePoint(n) { try { return String.fromCodePoint(n); } catch (_) { return ""; } }
function stripTags(s) { return decodeEntities(s.replace(/<[^>]*>/g, " ")).replace(/\s+/g, " ").trim(); }

function removeTag(html, tag) {
  const open = new RegExp("<" + tag + "(\\s[^>]*)?>", "gi");
  const close = new RegExp("</" + tag + "\\s*>", "gi");
  let out = "", last = 0, m;
  open.lastIndex = 0;
  while ((m = open.exec(html))) {
    if (m.index < last) continue;
    let depth = 1, pos = open.lastIndex, end = -1;
    const scan = new RegExp("<(/?)" + tag + "(\\s[^>]*)?>", "gi");
    scan.lastIndex = pos;
    let sm;
    while ((sm = scan.exec(html))) {
      depth += sm[1] ? -1 : 1;
      if (depth === 0) { end = scan.lastIndex; break; }
    }
    if (end === -1) break;
    out += html.slice(last, m.index) + " ";
    last = end;
    open.lastIndex = end;
  }
  return out + html.slice(last);
}

function extractMetadata(html, baseUrl) {
  const meta = {};
  const titleM = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  meta.title = titleM ? stripTags(titleM[1]) : "";
  const langM = html.match(/<html[^>]*\blang=["']([^"']+)["']/i);
  if (langM) meta.language = langM[1];
  const metaTags = html.match(/<meta\s[^>]*>/gi) || [];
  for (const tag of metaTags) {
    const name = (tag.match(/(?:name|property)=["']([^"']+)["']/i) || [])[1];
    const content = (tag.match(/content=["']([^"']*)["']/i) || [])[1];
    if (!name || content === undefined) continue;
    const key = name.toLowerCase();
    if (["description", "keywords", "author", "robots", "og:title", "og:description", "og:image", "og:type", "og:site_name", "twitter:title", "twitter:description", "twitter:image"].includes(key))
      meta[key.replace(":", "_")] = decodeEntities(content).trim();
  }
  const canon = html.match(/<link[^>]*rel=["']canonical["'][^>]*>/i);
  if (canon) {
    const href = (canon[0].match(/href=["']([^"']+)["']/i) || [])[1];
    if (href) try { meta.canonical = new URL(href, baseUrl).toString(); } catch (_) {}
  }
  if (!meta.description && meta.og_description) meta.description = meta.og_description;
  return meta;
}

function extractLinks(html, baseUrl) {
  const base = new URL(baseUrl);
  const seen = new Set(); const internal = []; const external = [];
  const re = /<a\s[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) && seen.size < 400) {
    const raw = decodeEntities(m[1].trim());
    if (!raw || /^(javascript:|tel:|data:|#)/i.test(raw)) continue;
    if (/^mailto:/i.test(raw)) continue;
    let u;
    try { u = new URL(raw, base); } catch (_) { continue; }
    if (u.protocol !== "http:" && u.protocol !== "https:") continue;
    u.hash = "";
    const key = u.toString();
    if (seen.has(key)) continue;
    seen.add(key);
    const item = { url: key, text: stripTags(m[2]).slice(0, 120) };
    if (u.hostname === base.hostname) internal.push(item); else external.push(item);
  }
  return { internal: internal.slice(0, 200), external: external.slice(0, 200) };
}

function htmlToMarkdown(html, baseUrl) {
  let h = html;
  h = h.replace(/<!--[\s\S]*?-->/g, " ");
  for (const tag of ["script", "style", "noscript", "svg", "iframe", "form", "button", "select", "textarea", "input", "canvas", "video", "audio", "object", "embed"])
    h = removeTag(h, tag);
  // Prefer main/article content when it carries real text.
  let body = h;
  const mainM = h.match(/<main[\s>][\s\S]*<\/main>/i) || h.match(/<article[\s>][\s\S]*<\/article>/i);
  if (mainM && stripTags(mainM[0]).length > 400) body = mainM[0];
  else {
    const bodyM = body.match(/<body[^>]*>([\s\S]*)<\/body>/i);
    if (bodyM) body = bodyM[1];
  }
  for (const tag of ["header", "nav", "footer", "aside"]) body = removeTag(body, tag);
  // Drop obvious boilerplate blocks by class/id keywords.
  body = body.replace(/<(div|section|span|ul)[^>]*(class|id)=["'][^"']*(cookie|popup|modal|newsletter|sidebar|advert|promo-banner|social-share|share-buttons|related-posts|breadcrumb|table-of-contents|vector-toc|interlanguage|language-list|lang-list|noprint|mw-jump|catlinks|navbox|printfooter|siteNotice)[^"']*["'][^>]*>[\s\S]*?<\/\1>/gi, " ");
  body = body.replace(/<sup[^>]*class=["'][^"']*reference[^"']*["'][^>]*>[\s\S]*?<\/sup>/gi, "");

  let md = body;
  md = md.replace(/<pre[^>]*>([\s\S]*?)<\/pre>/gi, (_, c) => "\n\n```\n" + decodeEntities(c.replace(/<[^>]*>/g, "")) + "\n```\n\n");
  md = md.replace(/<code[^>]*>([\s\S]*?)<\/code>/gi, (_, c) => "`" + stripTags(c) + "`");
  for (let i = 6; i >= 1; i--) {
    const re = new RegExp("<h" + i + "[^>]*>([\\s\\S]*?)</h" + i + ">", "gi");
    md = md.replace(re, (_, c) => "\n\n" + "#".repeat(i) + " " + stripTags(c) + "\n\n");
  }
  md = md.replace(/<img[^>]*>/gi, (tag) => {
    const src = (tag.match(/src=["']([^"']+)["']/i) || [])[1];
    const alt = (tag.match(/alt=["']([^"']*)["']/i) || [])[1] || "";
    if (!src || src.startsWith("data:")) return "";
    try { return "\n\n![" + decodeEntities(alt) + "](" + new URL(decodeEntities(src), baseUrl).toString() + ")\n\n"; }
    catch (_) { return ""; }
  });
  md = md.replace(/<a\s[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, (_, href, text) => {
    const t = stripTags(text);
    const raw = decodeEntities(href.trim());
    if (!t || /^(javascript:|#|mailto:|tel:)/i.test(raw)) return t;
    try { return "[" + t + "](" + new URL(raw, baseUrl).toString() + ")"; } catch (_) { return t; }
  });
  md = md.replace(/<(strong|b)[^>]*>([\s\S]*?)<\/\1>/gi, (_, _t, c) => "**" + stripTags(c) + "**");
  md = md.replace(/<(em|i)[^>]*>([\s\S]*?)<\/\1>/gi, (_, _t, c) => "*" + stripTags(c) + "*");
  md = md.replace(/<blockquote[^>]*>([\s\S]*?)<\/blockquote>/gi, (_, c) => "\n\n> " + stripTags(c) + "\n\n");
  md = md.replace(/<li[^>]*>([\s\S]*?)<\/li>/gi, (_, c) => "\n- " + stripTags(c));
  md = md.replace(/<tr[^>]*>([\s\S]*?)<\/tr>/gi, (_, c) => {
    const cells = [...c.matchAll(/<t[dh][^>]*>([\s\S]*?)<\/t[dh]>/gi)].map((x) => stripTags(x[1]));
    return cells.length ? "\n| " + cells.join(" | ") + " |" : "";
  });
  md = md.replace(/<hr[^>]*>/gi, "\n\n---\n\n");
  md = md.replace(/<br\s*\/?>/gi, "\n");
  md = md.replace(/<\/(p|div|section|article|main|ul|ol|table|figure|figcaption|details|summary)>/gi, "\n\n");
  md = md.replace(/<[^>]+>/g, " ");
  md = decodeEntities(md);
  md = md.split("\n").map((l) => l.replace(/[ \t]+/g, " ").trim()).join("\n");
  md = md.replace(/\n{3,}/g, "\n\n").trim();
  return md;
}

function markdownToText(md) {
  return md
    .replace(/!\[[^\]]*\]\([^)]*\)/g, "")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/^#{1,6}\s+/gm, "")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/\*([^*]+)\*/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

// ---------- core operations ----------
async function opScrape(rawUrl) {
  const started = Date.now();
  const url = await validateUrl(rawUrl);
  const robots = await getRobots(url.origin);
  const r = await safeFetch(url);
  assertHtml(r);
  const metadata = extractMetadata(r.body, r.finalUrl);
  const markdown = htmlToMarkdown(r.body, r.finalUrl);
  const text = markdownToText(markdown);
  const links = extractLinks(r.body, r.finalUrl);
  return {
    success: true,
    url: url.toString(),
    finalUrl: r.finalUrl,
    statusCode: r.status,
    title: metadata.title || "",
    description: metadata.description || "",
    metadata,
    markdown,
    text,
    links,
    wordCount: text ? text.split(/\s+/).length : 0,
    robots: { allowed: robotsAllows(robots, url.pathname), note: "Single user-requested page; robots.txt is enforced for map/crawl." },
    tookMs: Date.now() - started,
  };
}

async function fetchSitemapUrls(origin, robots, limit) {
  const candidates = [...robots.sitemaps.slice(0, 3), origin + "/sitemap.xml", origin + "/sitemap_index.xml"];
  const found = new Set();
  const queue = [...new Set(candidates)];
  let fetched = 0;
  while (queue.length && fetched < 6 && found.size < limit) {
    const smUrl = queue.shift();
    let u;
    try { u = await validateUrl(smUrl); } catch (_) { continue; }
    if (u.origin !== origin && fetched > 0) continue;
    try {
      const r = await safeFetch(u, { timeout: 6000, maxBytes: 1024 * 1024, accept: "application/xml,text/xml,*/*;q=0.5" });
      fetched++;
      if (r.status !== 200) continue;
      const locs = [...r.body.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => decodeEntities(m[1]));
      const isIndex = /<sitemapindex/i.test(r.body);
      for (const loc of locs) {
        if (isIndex) { if (queue.length < 8) queue.push(loc); }
        else {
          try {
            const lu = new URL(loc);
            if (lu.origin === origin) { lu.hash = ""; found.add(lu.toString()); }
          } catch (_) {}
          if (found.size >= limit) break;
        }
      }
    } catch (_) { /* sitemap optional */ }
  }
  return [...found];
}

async function opMap(rawUrl, limitRaw, maxUrls = MAP_MAX_URLS) {
  const started = Date.now();
  const limit = clampInt(limitRaw, 100, 1, maxUrls);
  const url = await validateUrl(rawUrl);
  const robots = await getRobots(url.origin);
  if (!robotsAllows(robots, url.pathname))
    throw httpError(403, "robots_disallowed", "robots.txt disallows crawling " + url.pathname + " on this site, so MintCrawl will not map it.");
  const [sitemapUrls, home] = await Promise.all([
    fetchSitemapUrls(url.origin, robots, limit),
    safeFetch(url).catch(() => null),
  ]);
  const fromLinks = [];
  if (home && home.status === 200) {
    for (const l of extractLinks(home.body, home.finalUrl).internal) fromLinks.push(l.url);
  }
  const all = [...new Set([...sitemapUrls, ...fromLinks])].slice(0, limit);
  return {
    success: true, url: url.toString(), count: all.length, urls: all,
    sources: { sitemap: sitemapUrls.length, homepageLinks: fromLinks.length },
    robots: { allowed: true },
    tookMs: Date.now() - started,
  };
}

async function opCrawl(rawUrl, limitRaw, maxPages = 10) {
  const started = Date.now();
  const limit = clampInt(limitRaw, 5, 1, Math.min(maxPages, CRAWL_MAX_PAGES));
  const start = await validateUrl(rawUrl);
  const robots = await getRobots(start.origin);
  if (!robotsAllows(robots, start.pathname))
    throw httpError(403, "robots_disallowed", "robots.txt disallows crawling " + start.pathname + " on this site, so MintCrawl will not crawl it.");
  const norm = (u) => { const x = new URL(u); x.hash = ""; if (x.pathname.length > 1) x.pathname = x.pathname.replace(/\/$/, ""); return x.toString(); };
  const queue = [norm(start.toString())];
  const seen = new Set(queue);
  const pages = [];
  let skippedRobots = 0, failed = 0;
  while (queue.length && pages.length < limit) {
    const batch = queue.splice(0, Math.min(3, limit - pages.length));
    const results = await Promise.all(batch.map(async (pageUrl) => {
      const u = new URL(pageUrl);
      if (!robotsAllows(robots, u.pathname)) { skippedRobots++; return null; }
      try {
        const r = await safeFetch(u, { timeout: 7000 });
        assertHtml(r);
        const metadata = extractMetadata(r.body, r.finalUrl);
        const markdown = htmlToMarkdown(r.body, r.finalUrl);
        const links = extractLinks(r.body, r.finalUrl).internal;
        return {
          url: pageUrl, finalUrl: r.finalUrl, statusCode: r.status,
          title: metadata.title || "",
          markdown: markdown.slice(0, limit > 10 ? 4000 : 8000),
          markdownTruncated: markdown.length > (limit > 10 ? 4000 : 8000),
          wordCount: markdownToText(markdown).split(/\s+/).filter(Boolean).length,
          _links: links.map((l) => l.url),
        };
      } catch (e) { failed++; return { url: pageUrl, error: e.message }; }
    }));
    for (const res of results) {
      if (!res) continue;
      const links = res._links || [];
      delete res._links;
      pages.push(res);
      for (const link of links) {
        try {
          const n = norm(link);
          const lu = new URL(n);
          if (lu.origin !== start.origin || seen.has(n)) continue;
          if (/\.(png|jpe?g|gif|svg|webp|pdf|zip|mp4|mp3|css|js|ico|xml|json)$/i.test(lu.pathname)) continue;
          seen.add(n); queue.push(n);
        } catch (_) {}
      }
    }
  }
  return {
    success: true, url: start.toString(), limit,
    pagesCrawled: pages.filter((p) => !p.error).length,
    pagesFailed: failed, skippedByRobots: skippedRobots,
    discoveredUrls: seen.size, pages,
    tookMs: Date.now() - started,
  };
}

async function opEmail(rawUrl) {
  const started = Date.now();
  const url = await validateUrl(rawUrl);
  const robots = await getRobots(url.origin);
  const r = await safeFetch(url);
  assertHtml(r);
  const found = new Map();
  const add = (email, source) => {
    const e = email.toLowerCase().replace(/[.,;:)]+$/, "");
    if (!/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/.test(e)) return;
    if (/(example\.|sentry|wixpress|domain\.com|yourdomain|@2x|\.(png|jpg|gif|svg|webp)$)/.test(e)) return;
    if (!found.has(e)) found.set(e, { email: e, source });
  };
  for (const m of r.body.matchAll(/mailto:([^"'?\s>]+)/gi)) add(decodeURIComponent(m[1]), "mailto link");
  const text = stripTags(r.body.replace(/<script[\s\S]*?<\/script>/gi, " "));
  for (const m of text.matchAll(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g)) add(m[0], "page text");
  const emails = [...found.values()].slice(0, 50);
  return {
    success: true, url: url.toString(), finalUrl: r.finalUrl,
    count: emails.length, emails,
    note: "Only email addresses publicly listed on this single page. Use them respectfully and follow anti-spam law.",
    robots: { allowed: robotsAllows(robots, url.pathname) },
    tookMs: Date.now() - started,
  };
}

function clampInt(v, dflt, min, max) {
  const n = parseInt(v, 10);
  if (Number.isNaN(n)) return dflt;
  return Math.min(max, Math.max(min, n));
}

// ---------- extract / batch / search ----------
async function opExtract(rawUrl) {
  const started = Date.now();
  const url = await validateUrl(rawUrl);
  const r = await safeFetch(url);
  assertHtml(r);
  const metadata = extractMetadata(r.body, r.finalUrl);
  const headings = [];
  for (const m of r.body.matchAll(/<h([1-3])[^>]*>([\s\S]*?)<\/h\1>/gi)) {
    const text = stripTags(m[2]);
    if (text) headings.push({ level: Number(m[1]), text: text.slice(0, 200) });
    if (headings.length >= 60) break;
  }
  const images = [];
  const imgSeen = new Set();
  for (const m of r.body.matchAll(/<img[^>]*>/gi)) {
    const src = (m[0].match(/(?:src|data-src)=["']([^"']+)["']/i) || [])[1];
    const alt = (m[0].match(/alt=["']([^"']*)["']/i) || [])[1] || "";
    if (!src || src.startsWith("data:")) continue;
    try {
      const abs = new URL(decodeEntities(src), r.finalUrl).toString();
      if (imgSeen.has(abs)) continue;
      imgSeen.add(abs);
      images.push({ src: abs, alt: decodeEntities(alt).slice(0, 160) });
    } catch (_) {}
    if (images.length >= 50) break;
  }
  const links = extractLinks(r.body, r.finalUrl);
  const socialHosts = ["facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com", "youtube.com", "github.com", "tiktok.com", "t.me", "wa.me"];
  const social = [...links.internal, ...links.external].filter((l) => {
    try { return socialHosts.some((h) => new URL(l.url).hostname.endsWith(h)); } catch (_) { return false; }
  });
  const text = stripTags(r.body.replace(/<script[\s\S]*?<\/script>/gi, " ").replace(/<style[\s\S]*?<\/style>/gi, " "));
  const emails = [...new Set((text.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [])
    .map((e) => e.toLowerCase()).filter((e) => !/(example\.|sentry|wixpress|\.(png|jpg|svg)$)/.test(e)))].slice(0, 30);
  const phones = [...new Set((text.match(/(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{2,4}\)?[\s-]?){2,4}\d{3,4}/g) || [])
    .map((p) => p.trim()).filter((p) => p.replace(/\D/g, "").length >= 9 && p.replace(/\D/g, "").length <= 15))].slice(0, 20);
  const markdown = htmlToMarkdown(r.body, r.finalUrl);
  return {
    success: true, url: url.toString(), finalUrl: r.finalUrl, statusCode: r.status,
    title: metadata.title || "", description: metadata.description || "", metadata,
    headings, images, links, socialLinks: social, emails, phones,
    wordCount: markdownToText(markdown).split(/\s+/).filter(Boolean).length,
    markdownExcerpt: markdown.slice(0, 2000),
    tookMs: Date.now() - started,
  };
}

async function opBatch(urls, maxUrls) {
  const started = Date.now();
  if (!Array.isArray(urls) || !urls.length)
    throw httpError(400, "missing_urls", "Provide 'urls' as an array of page URLs.");
  const list = urls.slice(0, maxUrls);
  const results = new Array(list.length);
  let next = 0;
  async function workerFn() {
    while (next < list.length) {
      const i = next++;
      try {
        const r = await opScrape(list[i]);
        results[i] = { url: list[i], success: true, finalUrl: r.finalUrl, title: r.title,
          description: r.description, markdown: r.markdown.slice(0, 8000),
          markdownTruncated: r.markdown.length > 8000, wordCount: r.wordCount };
      } catch (e) {
        results[i] = { url: list[i], success: false, error: e.message };
      }
    }
  }
  await Promise.all([workerFn(), workerFn(), workerFn()]);
  return { success: true, count: results.length, succeeded: results.filter((r) => r.success).length,
    results, tookMs: Date.now() - started };
}

const searchCache = new Map();
async function opSearch(env, query, limitRaw) {
  const started = Date.now();
  const q = String(query || "").trim().slice(0, 300);
  if (q.length < 2) throw httpError(400, "missing_query", "Provide a 'query' of at least 2 characters.");
  const limit = clampInt(limitRaw, 8, 1, 20);
  const cacheKey = q.toLowerCase() + "|" + limit;
  const cached = searchCache.get(cacheKey);
  if (cached && Date.now() - cached.at < 10 * 60 * 1000)
    return { ...cached.data, cached: true, tookMs: Date.now() - started };

  let results = null, provider = null;
  if (env && env.EXA_API_KEY) {
    provider = "exa";
    const res = await fetch("https://api.exa.ai/search", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-api-key": env.EXA_API_KEY },
      body: JSON.stringify({ query: q, numResults: limit, type: "auto",
        contents: { text: { maxCharacters: 1200 } } }),
      signal: AbortSignal.timeout(15000),
    });
    if (!res.ok) throw httpError(502, "search_provider_error", "Search provider answered HTTP " + res.status + ".");
    const data = await res.json();
    results = (data.results || []).map((r) => ({
      title: r.title || "", url: r.url, snippet: (r.text || "").replace(/\s+/g, " ").trim().slice(0, 600),
      publishedDate: r.publishedDate || null, author: r.author || null,
    }));
  } else if (env && env.TAVILY_API_KEY) {
    provider = "tavily";
    const res = await fetch("https://api.tavily.com/search", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ api_key: env.TAVILY_API_KEY, query: q, max_results: limit, include_answer: false }),
      signal: AbortSignal.timeout(15000),
    });
    if (!res.ok) throw httpError(502, "search_provider_error", "Search provider answered HTTP " + res.status + ".");
    const data = await res.json();
    results = (data.results || []).map((r) => ({
      title: r.title || "", url: r.url, snippet: (r.content || "").replace(/\s+/g, " ").trim().slice(0, 600),
      publishedDate: r.published_date || null, author: null,
    }));
  } else {
    throw httpError(503, "search_not_activated",
      "Search is being activated — the owner is connecting a search provider key. Scrape, Map, Crawl, Email, Extract and Batch already work.");
  }
  const out = { success: true, query: q, provider, count: results.length, results, cached: false, tookMs: Date.now() - started };
  searchCache.set(cacheKey, { at: Date.now(), data: out });
  if (searchCache.size > 500) searchCache.clear();
  return out;
}

// ---------- plans, credits, accounts (Cloudflare KV: MC_KV) ----------
const PLANS = {
  free:    { label: "Free",    credits: 500,   crawlMax: 10, mapMax: 500,  batchMax: 10, keysMax: 2 },
  starter: { label: "Starter", credits: 5000,  crawlMax: 25, mapMax: 1000, batchMax: 25, keysMax: 5 },
  pro:     { label: "Pro",     credits: 25000, crawlMax: 50, mapMax: 1000, batchMax: 50, keysMax: 10 },
};
const ANON = { label: "Anonymous", crawlMax: 5, mapMax: 100, batchMax: 3 };
const CREDIT_COST = { scrape: 1, extract: 1, email: 1, map: 2, search: 5, batchPerUrl: 1, crawlPerPage: 1 };

const enc = new TextEncoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (str) => Uint8Array.from(atob(str), (c) => c.charCodeAt(0));
async function sha256hex(text) {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(d)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
async function hashPassword(password, saltB64) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: unb64(saltB64), iterations: 100000 }, key, 256);
  return b64(bits);
}
function timingSafeEqual(a, b) {
  const x = enc.encode(String(a || "")), y = enc.encode(String(b || ""));
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] || 0) ^ (y[i] || 0);
  return diff === 0 && x.length > 0;
}
const validEmail = (e) => /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/.test(e) && e.length <= 254;
const cleanStr = (v, max) => (typeof v === "string" ? v.trim().slice(0, max) : "");
function randomToken(bytes = 32) {
  return b64(crypto.getRandomValues(new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function monthKey() { return new Date().toISOString().slice(0, 7); }
function planOf(user) {
  if (!user || !user.plan || user.plan === "free") return "free";
  return user.planUntil && Date.now() < user.planUntil ? user.plan : "free";
}
function usageOf(user) {
  if (!user.usage || user.usage.month !== monthKey())
    user.usage = { month: monthKey(), credits: 0, history: (user.usage && user.usage.history) || [] };
  return user.usage;
}
function publicUser(user) {
  const plan = planOf(user);
  const usage = usageOf(user);
  return { email: user.email, plan, planLabel: PLANS[plan].label,
    planUntil: plan === "free" ? null : user.planUntil,
    creditsTotal: PLANS[plan].credits, creditsUsed: usage.credits,
    creditsLeft: Math.max(0, PLANS[plan].credits - usage.credits),
    memberSince: user.created || null };
}
async function loadUser(env, email) {
  if (!env.MC_KV || !email) return null;
  const raw = await env.MC_KV.get("user:" + email);
  if (!raw) return null;
  const user = JSON.parse(raw);
  user.email = email;
  return user;
}
async function saveUser(env, user) {
  const { email, ...rec } = user;
  await env.MC_KV.put("user:" + email, JSON.stringify(rec));
}
function sessionCookie(token, maxAge) {
  return `mc_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
async function sessionUser(request, env) {
  if (!env.MC_KV) return null;
  const m = (request.headers.get("cookie") || "").match(/(?:^|;\s*)mc_session=([A-Za-z0-9_-]{32,128})/);
  if (!m) return null;
  const sessRaw = await env.MC_KV.get("sess:" + (await sha256hex(m[1])));
  if (!sessRaw) return null;
  let email = sessRaw, sessV = 0;
  try { const p = JSON.parse(sessRaw); if (p && p.e) { email = p.e; sessV = p.v || 0; } } catch (_) {}
  const user = await loadUser(env, email);
  if (!user || (user.pwdV || 0) !== sessV) return null;
  return user;
}
async function apiKeyUser(request, env) {
  if (!env.MC_KV) return null;
  const auth = request.headers.get("authorization") || "";
  const key = (auth.match(/^Bearer\s+(.+)$/i) || [])[1] || request.headers.get("x-api-key") || "";
  if (!key.startsWith("mc_live_")) return null;
  const raw = await env.MC_KV.get("apikey:" + (await sha256hex(key.trim())));
  if (!raw) return null;
  const rec = JSON.parse(raw);
  return loadUser(env, rec.email);
}
// Resolve caller: API key > session > anonymous. Returns {user, plan, limits}
async function caller(request, env) {
  const user = (await apiKeyUser(request, env)) || (await sessionUser(request, env));
  if (!user) return { user: null, plan: "anonymous", limits: ANON };
  const plan = planOf(user);
  return { user, plan, limits: PLANS[plan] };
}
async function chargeCredits(env, user, tool, target, credits) {
  if (!user || credits <= 0) return;
  const usage = usageOf(user);
  usage.credits += credits;
  usage.history = [{ at: new Date().toISOString(), tool, target: String(target || "").slice(0, 160), credits },
    ...(usage.history || [])].slice(0, 50);
  await saveUser(env, user);
}
function creditsGate(user, needed) {
  if (!user) return null;
  const plan = planOf(user);
  const left = PLANS[plan].credits - usageOf(user).credits;
  if (left < needed)
    return fail(402, "out_of_credits",
      "Monthly credits exhausted on the " + PLANS[plan].label + " plan (" + PLANS[plan].credits + "/month). Upgrade or wait for the 1st of next month.");
  return null;
}

// ---------- auth ----------
const authBuckets = new Map();
function authLimited(key, max) {
  const now = Date.now();
  const arr = (authBuckets.get(key) || []).filter((t) => now - t < 10 * 60 * 1000);
  arr.push(now);
  authBuckets.set(key, arr);
  return arr.length > max;
}
const csrfOk = (request) => request.headers.get("x-mc-client") === "web";
async function readJson(request, maxBytes = 16384) {
  const text = await request.text();
  if (text.length > maxBytes) return null;
  try { return JSON.parse(text); } catch (_) { return null; }
}

async function handleAuth(request, env, action) {
  if (!env.MC_KV) return fail(503, "accounts_unavailable", "Accounts are not configured on this deployment yet.");
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  if (action === "me") {
    const user = await sessionUser(request, env);
    return json({ success: true, user: user ? publicUser(user) : null });
  }
  if (request.method !== "POST") return fail(405, "method_not_allowed", "Use POST.");
  if (!csrfOk(request)) return fail(403, "invalid_request", "Invalid request.");
  if (action === "logout") {
    const m = (request.headers.get("cookie") || "").match(/(?:^|;\s*)mc_session=([A-Za-z0-9_-]{32,128})/);
    if (m) await env.MC_KV.delete("sess:" + (await sha256hex(m[1])));
    const r = json({ success: true });
    r.headers.set("Set-Cookie", sessionCookie("", 0));
    return r;
  }
  if (authLimited("auth:" + ip, 30)) return fail(429, "rate_limited", "Too many attempts. Please wait a few minutes.");
  const body = await readJson(request);
  if (!body) return fail(400, "invalid_json", "Invalid request.");
  const email = cleanStr(body.email, 254).toLowerCase();
  const password = typeof body.password === "string" ? body.password : "";
  if (action === "forgot") return handleForgot(request, env, email);
  if (action === "reset") return handleReset(request, env, body, password);
  if (!validEmail(email)) return fail(400, "invalid_email", "Please enter a valid email address.");
  if (password.length < 10 || password.length > 200)
    return fail(400, "weak_password", "Password must be at least 10 characters.");

  if (action === "register") {
    if (await env.MC_KV.get("user:" + email))
      return fail(409, "email_exists", "An account with this email already exists — log in instead.");
    const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
    const user = { salt, hash: await hashPassword(password, salt), plan: "free", planUntil: null,
      created: new Date().toISOString(), keys: [], usage: { month: monthKey(), credits: 0, history: [] } };
    await env.MC_KV.put("user:" + email, JSON.stringify(user));
    let idx = [];
    try { idx = JSON.parse((await env.MC_KV.get("user:index")) || "[]"); } catch (_) {}
    if (!idx.includes(email)) { idx.unshift(email); await env.MC_KV.put("user:index", JSON.stringify(idx.slice(0, 2000))); }
  } else if (action === "login") {
    if (authLimited("login:" + email, 12))
      return fail(429, "rate_limited", "Too many login attempts for this email. Please wait a few minutes.");
    const raw = await env.MC_KV.get("user:" + email);
    const salt = raw ? JSON.parse(raw).salt : b64(new Uint8Array(16));
    const hash = await hashPassword(password, salt);
    if (!raw || !timingSafeEqual(hash, JSON.parse(raw).hash))
      return fail(401, "bad_credentials", "Email or password is incorrect.");
  } else return fail(404, "not_found", "Not found.");

  const token = randomToken(32);
  const user = await loadUser(env, email);
  await env.MC_KV.put("sess:" + (await sha256hex(token)),
    JSON.stringify({ e: email, v: user.pwdV || 0 }), { expirationTtl: 30 * 24 * 3600 });
  const r = json({ success: true, user: publicUser(user) });
  r.headers.set("Set-Cookie", sessionCookie(token, 30 * 24 * 3600));
  return r;
}

const RESET_GENERIC = "If an account exists for this email, your reset request has been recorded. " +
  "We send reset links manually, usually within 24 hours — check your inbox (and spam). " +
  "The link works once and expires 1 hour after it is created.";
async function handleForgot(request, env, email) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  if (authLimited("forgot-ip:" + ip, 6) || (email && authLimited("forgot:" + email, 4)))
    return fail(429, "rate_limited", "Too many reset requests. Please wait a few minutes.");
  if (validEmail(email) && await env.MC_KV.get("user:" + email)) {
    await env.MC_KV.put("resetreq:" + email,
      JSON.stringify({ email, at: new Date().toISOString(), status: "pending" }),
      { expirationTtl: 7 * 24 * 3600 });
    let idx = [];
    try { idx = JSON.parse((await env.MC_KV.get("resetreq:index")) || "[]"); } catch (_) {}
    if (!idx.includes(email)) { idx.unshift(email); await env.MC_KV.put("resetreq:index", JSON.stringify(idx.slice(0, 100))); }
  }
  return json({ success: true, message: RESET_GENERIC });
}
async function makeResetToken(env, email) {
  const token = randomToken(32);
  await env.MC_KV.put("reset:" + (await sha256hex(token)),
    JSON.stringify({ email, exp: Date.now() + 3600 * 1000 }), { expirationTtl: 3600 });
  return token;
}
async function handleReset(request, env, body, password) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  if (authLimited("reset-ip:" + ip, 12)) return fail(429, "rate_limited", "Too many attempts. Please wait a few minutes.");
  const token = cleanStr(body.token, 128);
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(token))
    return fail(400, "bad_token", "This reset link is not valid. Request a new one.");
  if (password.length < 10 || password.length > 200)
    return fail(400, "weak_password", "Password must be at least 10 characters.");
  const key = "reset:" + (await sha256hex(token));
  const raw = await env.MC_KV.get(key);
  if (!raw) return fail(400, "bad_token", "This reset link is not valid or was already used. Request a new one.");
  const rec = JSON.parse(raw);
  if (!rec.exp || Date.now() > rec.exp) {
    await env.MC_KV.delete(key);
    return fail(400, "token_expired", "This reset link has expired (links last 1 hour). Request a new one.");
  }
  const user = await loadUser(env, rec.email);
  if (!user) return fail(400, "bad_token", "This reset link is not valid. Request a new one.");
  await env.MC_KV.delete(key);
  user.salt = b64(crypto.getRandomValues(new Uint8Array(16)));
  user.hash = await hashPassword(password, user.salt);
  user.pwdV = (user.pwdV || 0) + 1;
  await saveUser(env, user);
  await env.MC_KV.delete("resetreq:" + rec.email);
  const r = json({ success: true, message: "Password changed. Log in with your new password." });
  r.headers.set("Set-Cookie", sessionCookie("", 0));
  return r;
}

// ---------- dashboard / API keys ----------
async function handleDashboard(request, env) {
  const user = await sessionUser(request, env);
  if (!user) return fail(401, "login_required", "Please log in first.");
  const usage = usageOf(user);
  return json({ success: true, user: publicUser(user),
    history: (usage.history || []).slice(0, 30),
    keys: (user.keys || []).map((k) => ({ id: k.id, name: k.name, prefix: k.prefix, created: k.created })) });
}
async function handleKeyCreate(request, env) {
  if (!csrfOk(request)) return fail(403, "invalid_request", "Invalid request.");
  const user = await sessionUser(request, env);
  if (!user) return fail(401, "login_required", "Please log in first.");
  const plan = planOf(user);
  user.keys = user.keys || [];
  if (user.keys.length >= PLANS[plan].keysMax)
    return fail(402, "key_limit", "The " + PLANS[plan].label + " plan allows " + PLANS[plan].keysMax + " API keys. Revoke one or upgrade.");
  const body = await readJson(request) || {};
  const name = cleanStr(body.name, 60) || "API key";
  const key = "mc_live_" + randomToken(30);
  const hash = await sha256hex(key);
  const rec = { id: randomToken(9), name, prefix: key.slice(0, 15) + "…", hash, created: new Date().toISOString() };
  user.keys.push(rec);
  await saveUser(env, user);
  await env.MC_KV.put("apikey:" + hash, JSON.stringify({ email: user.email, id: rec.id }));
  return json({ success: true, key, id: rec.id, name,
    note: "Copy this key now — it is stored hashed and cannot be shown again." });
}
async function handleKeyRevoke(request, env) {
  if (!csrfOk(request)) return fail(403, "invalid_request", "Invalid request.");
  const user = await sessionUser(request, env);
  if (!user) return fail(401, "login_required", "Please log in first.");
  const body = await readJson(request) || {};
  const rec = (user.keys || []).find((k) => k.id === body.id);
  if (!rec) return fail(404, "not_found", "Key not found.");
  user.keys = user.keys.filter((k) => k.id !== body.id);
  await saveUser(env, user);
  await env.MC_KV.delete("apikey:" + rec.hash);
  return json({ success: true, revoked: rec.id });
}

// ---------- manual payments / contact / admin ----------
const PAY_METHODS = ["binance", "bkash", "nagad", "rocket", "upay", "payoneer"];
const PAY_PLANS = { starter: { usd: 9, bdt: 999 }, pro: { usd: 29, bdt: 2999 } };
async function pushIndex(env, key, id, cap = 500) {
  let idx = [];
  try { idx = JSON.parse((await env.MC_KV.get(key)) || "[]"); } catch (_) {}
  idx.unshift(id);
  await env.MC_KV.put(key, JSON.stringify(idx.slice(0, cap)));
}
async function handlePaySubmit(request, env) {
  if (!csrfOk(request)) return fail(403, "invalid_request", "Invalid request.");
  const user = await sessionUser(request, env);
  if (!user) return fail(401, "login_required", "Log in first, then submit your payment claim.");
  const body = await readJson(request) || {};
  const plan = cleanStr(body.plan, 20), method = cleanStr(body.method, 20);
  const txid = cleanStr(body.txid, 120), sender = cleanStr(body.sender, 120);
  if (!PAY_PLANS[plan]) return fail(400, "bad_plan", "Choose Starter or Pro.");
  if (!PAY_METHODS.includes(method)) return fail(400, "bad_method", "Please choose a payment method.");
  if (txid.length < 4) return fail(400, "bad_txid", "Please enter the transaction ID from your payment.");
  const id = "pay_" + randomToken(9);
  const rec = { id, email: user.email, plan, method, txid, sender,
    amountUsd: PAY_PLANS[plan].usd, amountBdt: PAY_PLANS[plan].bdt,
    status: "pending", at: new Date().toISOString() };
  await env.MC_KV.put("pay:" + id, JSON.stringify(rec));
  await pushIndex(env, "pay:index", id);
  return json({ success: true, claim: rec,
    message: "Payment claim received. We verify manually — your plan activates usually within 24 hours. Keep your transaction ID safe." });
}
async function handleContact(request, env) {
  if (!csrfOk(request)) return fail(403, "invalid_request", "Invalid request.");
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  if (authLimited("contact:" + ip, 6)) return fail(429, "rate_limited", "Too many messages. Please wait a few minutes.");
  if (!env.MC_KV) return fail(503, "unavailable", "Contact form is not configured yet.");
  const body = await readJson(request) || {};
  const name = cleanStr(body.name, 100), email = cleanStr(body.email, 254).toLowerCase();
  const message = cleanStr(body.message, 4000);
  if (!validEmail(email)) return fail(400, "invalid_email", "Please enter a valid email so we can reply.");
  if (message.length < 5) return fail(400, "empty_message", "Please write your question.");
  const id = "msg_" + randomToken(9);
  await env.MC_KV.put("contact:" + id, JSON.stringify({ id, name, email, message, at: new Date().toISOString(), status: "new" }));
  await pushIndex(env, "contact:index", id);
  return json({ success: true, message: "Thanks — your question is in. We reply by email, usually within 1–2 days." });
}
function adminOk(request, env) {
  return !!(env.ADMIN_KEY && timingSafeEqual(request.headers.get("x-admin-key") || "", env.ADMIN_KEY));
}
async function handleAdmin(request, env, action) {
  if (!env.MC_KV) return fail(503, "unavailable", "KV not configured.");
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  if (authLimited("admin:" + ip, 60)) return fail(429, "rate_limited", "Too many attempts.");
  if (!adminOk(request, env)) return fail(401, "unauthorized", "Not authorised.");
  if (action === "overview") {
    const [pays, contacts, users, resets] = await Promise.all([
      env.MC_KV.get("pay:index"), env.MC_KV.get("contact:index"),
      env.MC_KV.get("user:index"), env.MC_KV.get("resetreq:index")]);
    const payIds = JSON.parse(pays || "[]").slice(0, 50);
    const payments = [];
    for (const id of payIds) { const r = await env.MC_KV.get("pay:" + id); if (r) payments.push(JSON.parse(r)); }
    const contactIds = JSON.parse(contacts || "[]").slice(0, 50);
    const messages = [];
    for (const id of contactIds) { const r = await env.MC_KV.get("contact:" + id); if (r) messages.push(JSON.parse(r)); }
    const emails = JSON.parse(users || "[]");
    const userList = [];
    for (const e of emails.slice(0, 100)) {
      const u = await loadUser(env, e);
      if (u) userList.push({ ...publicUser(u), keys: (u.keys || []).length });
    }
    return json({ success: true, payments, messages, users: userList,
      resetRequests: JSON.parse(resets || "[]"),
      totals: { users: emails.length, payments: payIds.length, messages: contactIds.length } });
  }
  const body = await readJson(request) || {};
  if (action === "approve" || action === "reject") {
    const raw = await env.MC_KV.get("pay:" + cleanStr(body.id, 60));
    if (!raw) return fail(404, "not_found", "Payment claim not found.");
    const rec = JSON.parse(raw);
    if (rec.status !== "pending") return fail(409, "already_decided", "Already " + rec.status + ".");
    rec.status = action === "approve" ? "approved" : "rejected";
    rec.decidedAt = new Date().toISOString();
    await env.MC_KV.put("pay:" + rec.id, JSON.stringify(rec));
    if (action === "approve") {
      const user = await loadUser(env, rec.email);
      if (user) {
        user.plan = rec.plan;
        user.planUntil = Date.now() + 30 * 24 * 3600 * 1000;
        user.usage = { month: monthKey(), credits: 0, history: (user.usage && user.usage.history) || [] };
        await saveUser(env, user);
      }
    }
    return json({ success: true, payment: rec });
  }
  if (action === "reset-link") {
    const email = cleanStr(body.email, 254).toLowerCase();
    const user = await loadUser(env, email);
    if (!user) return fail(404, "not_found", "No account with that email.");
    const token = await makeResetToken(env, email);
    await env.MC_KV.delete("resetreq:" + email);
    return json({ success: true, email, resetUrl: "https://mintcrawl.moinulstudio.xyz/login.html?reset=" + token,
      note: "Send this link to the user yourself. It works once and expires in 1 hour." });
  }
  if (action === "grant") { // owner comp: activate a plan without payment
    const email = cleanStr(body.email, 254).toLowerCase();
    const plan = cleanStr(body.plan, 20);
    if (!PLANS[plan]) return fail(400, "bad_plan", "Unknown plan.");
    const user = await loadUser(env, email);
    if (!user) return fail(404, "not_found", "No account with that email.");
    user.plan = plan;
    user.planUntil = plan === "free" ? null : Date.now() + 30 * 24 * 3600 * 1000;
    await saveUser(env, user);
    return json({ success: true, user: publicUser(user) });
  }
  return fail(404, "not_found", "Unknown admin action.");
}

// ---------- MCP server (Streamable HTTP, stateless JSON-RPC) ----------
const MCP_TOOLS = [
  { name: "mintcrawl_scrape", description: "Scrape one public web page and return clean Markdown, plain text, title, description, metadata and links. Server-rendered HTML only (no JavaScript rendering).",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: "object", properties: { url: { type: "string", description: "The page URL" } }, required: ["url"] } },
  { name: "mintcrawl_search", description: "Search the web and return titles, URLs and snippets. Costs 5 credits with an API key.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: "object", properties: { query: { type: "string" }, limit: { type: "number", description: "Max results (default 8, max 20)" } }, required: ["query"] } },
  { name: "mintcrawl_map", description: "Discover URLs on a website from its sitemap.xml and homepage links (same domain, respects robots.txt).",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: "object", properties: { url: { type: "string" }, limit: { type: "number" } }, required: ["url"] } },
  { name: "mintcrawl_crawl", description: "Crawl a website breadth-first (same domain, respects robots.txt) and return clean Markdown per page. Anonymous: 5 pages; free account key: 10; Pro: 50.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: "object", properties: { url: { type: "string" }, limit: { type: "number" } }, required: ["url"] } },
  { name: "mintcrawl_email", description: "Find email addresses publicly listed on one web page (text and mailto links). Single page only.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] } },
  { name: "mintcrawl_extract", description: "Extract structured data from one page: headings, images, links, social profiles, emails, phones and metadata as JSON.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] } },
  { name: "mintcrawl_batch", description: "Scrape several URLs in one call. Anonymous: 3 URLs; free key: 10; Pro: 50.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: "object", properties: { urls: { type: "array", items: { type: "string" } } }, required: ["urls"] } },
];

// Runs a tool with plan limits + credit accounting. Returns result object.
async function runTool(env, who, name, args = {}) {
  const limits = who.limits;
  const need = { scrape: 1, extract: 1, email: 1, map: 2, search: 5 }[name] || 1;
  const gate = creditsGate(who.user, name === "batch" ? Math.min((args.urls || []).length, limits.batchMax) : need);
  if (gate) { const d = await gate.json(); throw httpError(402, d.error.code, d.error.message); }
  let result, credits = need, target = args.url || args.query || "";
  switch (name) {
    case "scrape": {
      result = await opScrape(args.url);
      if (result.markdown.length > 30000) { result.markdown = result.markdown.slice(0, 30000); result.markdownTruncated = true; }
      if (result.text.length > 30000) result.text = result.text.slice(0, 30000);
      break;
    }
    case "search": result = await opSearch(env, args.query, args.limit); break;
    case "map": result = await opMap(args.url, args.limit, limits.mapMax); break;
    case "crawl":
      result = await opCrawl(args.url, args.limit, limits.crawlMax);
      credits = Math.max(1, result.pagesCrawled);
      break;
    case "email": result = await opEmail(args.url); break;
    case "extract": result = await opExtract(args.url); break;
    case "batch":
      result = await opBatch(args.urls, limits.batchMax);
      credits = Math.max(1, result.succeeded);
      target = (args.urls || []).length + " urls";
      break;
    default: throw httpError(400, "unknown_tool", "Unknown tool: " + name);
  }
  if (who.user) {
    await chargeCredits(env, who.user, name, target, credits);
    result.creditsCharged = credits;
    result.creditsLeft = Math.max(0, PLANS[who.plan].credits - usageOf(who.user).credits);
  }
  return result;
}

async function handleMcp(request, env) {
  if (request.method === "GET")
    return json({ name: "MintCrawl MCP", transport: "streamable-http", endpoint: "/mcp",
      tools: MCP_TOOLS.map((t) => t.name), docs: "https://mintcrawl.moinulstudio.xyz/docs.html#mcp",
      auth: "Optional. Send Authorization: Bearer mc_live_… for plan limits; keyless use has small free limits." });
  if (request.method !== "POST") return fail(405, "method_not_allowed", "POST JSON-RPC to /mcp.");
  let msg;
  try { msg = await request.json(); } catch (_) {
    return json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const reply = (result) => json({ jsonrpc: "2.0", id: msg.id ?? null, result });
  switch (msg.method) {
    case "initialize":
      return reply({
        protocolVersion: (msg.params && msg.params.protocolVersion) || "2025-03-26",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "mintcrawl", version: "2.0.0" },
        instructions: "MintCrawl turns public web pages into clean Markdown. mintcrawl_scrape one page, mintcrawl_search the web, mintcrawl_map to discover URLs, mintcrawl_crawl many pages, mintcrawl_extract structured JSON, mintcrawl_batch several URLs, mintcrawl_email for publicly listed emails.",
      });
    case "notifications/initialized":
    case "notifications/cancelled":
      return new Response(null, { status: 202, headers: CORS });
    case "ping": return reply({});
    case "tools/list": return reply({ tools: MCP_TOOLS });
    case "tools/call": {
      const fullName = (msg.params && msg.params.name) || "";
      const name = fullName.replace(/^mintcrawl_/, "");
      const args = (msg.params && msg.params.arguments) || {};
      if (rateLimited(request, name === "crawl" || name === "batch" ? 5 : 1))
        return reply({ content: [{ type: "text", text: "Rate limit reached (" + RATE_LIMIT_PER_MIN + " requests/minute per IP). Wait a minute and try again." }], isError: true });
      try {
        const who = await caller(request, env);
        const result = await runTool(env, who, name, args);
        return reply({ content: [{ type: "text", text: JSON.stringify(result, null, 2) }], isError: false });
      } catch (e) {
        return reply({ content: [{ type: "text", text: "MintCrawl error: " + e.message }], isError: true });
      }
    }
    default:
      return json({ jsonrpc: "2.0", id: msg.id ?? null, error: { code: -32601, message: "Method not found: " + msg.method } });
  }
}

// ---------- router ----------
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    if (path === "/mcp") return handleMcp(request, env);

    if (path.startsWith("/api/")) {
      try {
        if (path === "/api/health")
          return json({ success: true, service: "MintCrawl", version: "2.0.0",
            endpoints: ["/api/scrape", "/api/search", "/api/map", "/api/crawl", "/api/email", "/api/extract", "/api/batch", "/mcp"],
            searchConfigured: !!(env.EXA_API_KEY || env.TAVILY_API_KEY),
            accountsConfigured: !!env.MC_KV,
            plans: PLANS, anonymous: ANON, creditCosts: CREDIT_COST,
            requestsPerMinutePerIp: RATE_LIMIT_PER_MIN });
        if (path.startsWith("/api/auth/")) return handleAuth(request, env, path.slice("/api/auth/".length));
        if (path === "/api/dashboard") return handleDashboard(request, env);
        if (path === "/api/keys" && request.method === "POST") return handleKeyCreate(request, env);
        if (path === "/api/keys/revoke" && request.method === "POST") return handleKeyRevoke(request, env);
        if (path === "/api/pay/submit") return handlePaySubmit(request, env);
        if (path === "/api/contact") return handleContact(request, env);
        if (path.startsWith("/api/admin/")) return handleAdmin(request, env, path.slice("/api/admin/".length));

        const toolMatch = path.match(/^\/api\/(scrape|search|map|crawl|email|extract|batch)$/);
        if (toolMatch) {
          const tool = toolMatch[1];
          if (rateLimited(request, tool === "crawl" || tool === "batch" ? 5 : 1))
            return fail(429, "rate_limited", "Rate limit reached (" + RATE_LIMIT_PER_MIN + " requests/minute per IP). Wait a minute and try again.");
          let body = {};
          if (request.method === "POST") {
            body = await readJson(request, 65536);
            if (!body) return fail(400, "invalid_json", "Send a JSON body like {\"url\": \"https://example.com\"}.");
          } else if (request.method === "GET") body = Object.fromEntries(url.searchParams);
          else return fail(405, "method_not_allowed", "Use GET or POST.");
          const who = await caller(request, env);
          return json(await runTool(env, who, tool, body));
        }
        return fail(404, "not_found", "Unknown endpoint. See https://mintcrawl.moinulstudio.xyz/docs.html");
      } catch (e) {
        return fail(e.status || 500, typeof e.code === "string" ? e.code : "internal_error",
          e.message || "Something went wrong.");
      }
    }

    if (path === "/favicon.ico")
      return Response.redirect(new URL("/favicon.svg", url).toString(), 302);
    const res = await env.ASSETS.fetch(request);
    const headers = new Headers(res.headers);
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    headers.set("X-Frame-Options", "DENY");
    headers.set("Cross-Origin-Opener-Policy", "same-origin");
    headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()");
    headers.set("Content-Security-Policy",
      "default-src 'self'; script-src 'self' 'unsafe-inline'; " +
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
      "font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data:; " +
      "connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; " +
      "frame-ancestors 'none'; upgrade-insecure-requests");
    if (path === "/" || path.endsWith(".html")) headers.set("Cache-Control", "no-cache");
    return new Response(res.body, { status: res.status, headers });
  },
};
