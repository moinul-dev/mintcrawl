// MintCrawl shared: theme, nav auth state, code tabs, playground
(function () {
  "use strict";
  // theme (respect system preference until user chooses)
  var saved = localStorage.getItem("mintcrawl-theme");
  if (!saved) saved = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  document.documentElement.dataset.theme = saved;
  var toggle = document.getElementById("themeToggle");
  if (toggle) toggle.addEventListener("click", function () {
    var next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("mintcrawl-theme", next);
  });

  // nav auth state
  var navAuth = document.getElementById("navAuth");
  if (navAuth) fetch("/api/auth/me").then(function (r) { return r.json(); }).then(function (d) {
    if (d.user) { navAuth.textContent = "Dashboard"; navAuth.href = "dashboard.html"; }
  }).catch(function () {});

  // code tabs + copy (docs / home)
  document.querySelectorAll(".code-card").forEach(function (card) {
    var cardTabs = card.querySelectorAll(".code-tab");
    cardTabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        cardTabs.forEach(function (t) { t.classList.remove("active"); });
        tab.classList.add("active");
        card.querySelectorAll(".code-block").forEach(function (b) { b.hidden = b.id !== tab.dataset.code; });
      });
    });
    var copyBtn = card.querySelector(".copy-code");
    if (copyBtn) copyBtn.addEventListener("click", function () {
      var visible = card.querySelector(".code-block:not([hidden]) code");
      navigator.clipboard.writeText(visible.textContent).then(function () {
        copyBtn.textContent = "Copied ✓";
        setTimeout(function () { copyBtn.textContent = "Copy"; }, 1600);
      });
    });
  });

  // playground (home only)
  var form = document.getElementById("pgForm");
  if (!form) return;
  var HINTS = {
    scrape: "Scrape returns one page as clean Markdown + metadata + links. (1 credit with an account)",
    search: "Search the web and get titles, URLs and snippets. (5 credits with an account)",
    map: "Map discovers URLs from the site's sitemap and homepage links — robots.txt respected. (2 credits)",
    crawl: "Crawl scrapes pages breadth-first, same domain, robots.txt respected. Anonymous 5 pages, free account 10. (1 credit/page)",
    email: "Email finds addresses publicly listed on that one page — text and mailto links. (1 credit)",
    extract: "Extract returns structured JSON: headings, images, links, socials, emails, phones. (1 credit)",
    batch: "Batch scrapes several URLs at once, one per line. Anonymous 3, free account 10. (1 credit/URL)"
  };
  var PLACEHOLDERS = {
    scrape: "https://en.wikipedia.org/wiki/Web_scraping",
    search: "Search the web… e.g. best markdown parsers",
    map: "https://www.python.org",
    crawl: "https://www.python.org",
    email: "https://example.com/contact",
    extract: "https://www.python.org",
    batch: ""
  };
  var tool = "scrape", lastData = null, view = "pretty";
  var tabs = document.querySelectorAll(".pg-tab");
  var urlInput = document.getElementById("pgUrl");
  var batchInput = document.getElementById("pgBatch");
  var limitWrap = document.getElementById("pgLimitWrap");
  var limitInput = document.getElementById("pgLimit");
  var runBtn = document.getElementById("pgRun");
  var hint = document.getElementById("pgHint");
  var resultBox = document.getElementById("pgResult");
  var output = document.getElementById("pgOutput");
  var stats = document.getElementById("pgStats");
  var errorBox = document.getElementById("pgError");

  function setTool(t) {
    tool = t;
    tabs.forEach(function (tab) {
      var on = tab.dataset.tool === t;
      tab.classList.toggle("active", on);
      tab.setAttribute("aria-selected", on ? "true" : "false");
    });
    hint.textContent = HINTS[t];
    limitWrap.hidden = t !== "crawl";
    urlInput.hidden = t === "batch";
    if (batchInput) batchInput.hidden = t !== "batch";
    urlInput.placeholder = PLACEHOLDERS[t];
    if (t === "search" && /^https?:\/\//.test(urlInput.value)) urlInput.value = "best markdown parsers 2026";
    if (t !== "search" && urlInput.value === "best markdown parsers 2026")
      urlInput.value = "https://en.wikipedia.org/wiki/Web_scraping";
  }
  tabs.forEach(function (tab) { tab.addEventListener("click", function () { setTool(tab.dataset.tool); }); });
  var wanted = new URLSearchParams(location.search).get("tool");
  if (wanted && HINTS[wanted]) setTool(wanted);

  document.querySelectorAll(".chip").forEach(function (chip) {
    chip.addEventListener("click", function () {
      if (tool === "search" || tool === "batch") setTool("scrape");
      urlInput.value = chip.dataset.url;
      form.requestSubmit();
    });
  });

  function prettyText(d) {
    if (d.results && d.query !== undefined)
      return d.results.map(function (r, i) {
        return (i + 1) + ". " + r.title + "\n   " + r.url + (r.snippet ? "\n   " + r.snippet : "");
      }).join("\n\n") || "No results.";
    if (d.results && d.count !== undefined)
      return d.results.map(function (r) {
        return r.success ? "## " + (r.title || r.url) + "\n" + r.url + "\n\n" + r.markdown
          : "## " + r.url + "\n\n⚠ " + r.error;
      }).join("\n\n---\n\n");
    if (d.headings)
      return "# " + (d.title || "(no title)") + "\n\n" +
        "Headings:\n" + d.headings.map(function (h) { return "  ".repeat(h.level - 1) + "- " + h.text; }).join("\n") +
        "\n\nSocial: " + (d.socialLinks.map(function (l) { return l.url; }).join(", ") || "none") +
        "\nEmails: " + (d.emails.join(", ") || "none") +
        "\nPhones: " + (d.phones.join(", ") || "none") +
        "\nImages: " + d.images.length + " · Links: " + (d.links.internal.length + d.links.external.length) +
        "\n\n" + d.markdownExcerpt;
    if (d.markdown !== undefined && !d.pages)
      return "# " + (d.title || "(no title)") + "\n\n" + (d.description ? "> " + d.description + "\n\n" : "") + d.markdown;
    if (d.urls) return d.urls.join("\n");
    if (d.pages) return d.pages.map(function (p) {
      return p.error ? "## " + p.url + "\n\n⚠ " + p.error
        : "## " + (p.title || p.url) + "\n" + p.url + "\n\n" + p.markdown;
    }).join("\n\n---\n\n");
    if (d.emails) return d.emails.length
      ? d.emails.map(function (e) { return e.email + "   (" + e.source + ")"; }).join("\n")
      : "No publicly listed email addresses found on this page.";
    return JSON.stringify(d, null, 2);
  }
  function statChips(d) {
    var chips = [];
    if (d.wordCount !== undefined) chips.push(d.wordCount.toLocaleString() + " words");
    if (d.links) chips.push((d.links.internal.length + d.links.external.length) + " links");
    if (d.count !== undefined) chips.push(d.count + (d.urls ? " URLs" : d.results ? " results" : " emails"));
    if (d.pagesCrawled !== undefined) chips.push(d.pagesCrawled + " pages crawled");
    if (d.succeeded !== undefined) chips.push(d.succeeded + "/" + d.count + " succeeded");
    if (d.statusCode) chips.push("HTTP " + d.statusCode);
    if (d.creditsLeft !== undefined) chips.push(d.creditsLeft.toLocaleString() + " credits left");
    if (d.tookMs !== undefined) chips.push(d.tookMs + " ms");
    return chips.map(function (c) { return '<span class="stat">' + c + "</span>"; }).join("");
  }
  function render() {
    if (!lastData) return;
    output.textContent = view === "json" ? JSON.stringify(lastData, null, 2) : prettyText(lastData);
    stats.innerHTML = statChips(lastData);
    document.getElementById("viewPretty").classList.toggle("active", view === "pretty");
    document.getElementById("viewJson").classList.toggle("active", view === "json");
  }
  document.getElementById("viewPretty").addEventListener("click", function () { view = "pretty"; render(); });
  document.getElementById("viewJson").addEventListener("click", function () { view = "json"; render(); });
  document.getElementById("copyResult").addEventListener("click", function (e) {
    navigator.clipboard.writeText(output.textContent).then(function () {
      e.target.textContent = "Copied ✓";
      setTimeout(function () { e.target.textContent = "Copy"; }, 1600);
    });
  });
  document.getElementById("downloadResult").addEventListener("click", function () {
    var blob = new Blob([prettyText(lastData)], { type: "text/markdown" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "mintcrawl-result.md";
    a.click();
    URL.revokeObjectURL(a.href);
  });

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var body = {};
    if (tool === "batch") {
      body.urls = batchInput.value.split(/\n+/).map(function (s) { return s.trim(); }).filter(Boolean);
      if (!body.urls.length) { batchInput.focus(); return; }
    } else if (tool === "search") {
      body.query = urlInput.value.trim(); body.limit = 8;
      if (!body.query) { urlInput.focus(); return; }
    } else {
      body.url = urlInput.value.trim();
      if (!body.url) { urlInput.focus(); return; }
      if (tool === "crawl") body.limit = Math.min(50, Math.max(1, parseInt(limitInput.value, 10) || 5));
      if (tool === "map") body.limit = 200;
    }
    errorBox.hidden = true;
    resultBox.hidden = false;
    output.textContent = "🌱 MintCrawl is working on it…";
    stats.innerHTML = "";
    runBtn.disabled = true;
    runBtn.textContent = "Working…";
    fetch("/api/" + tool, { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body) })
      .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, d: d }; }); })
      .then(function (res) {
        if (!res.ok || res.d.success === false)
          throw new Error((res.d.error && res.d.error.message) || "Request failed.");
        lastData = res.d; view = "pretty"; render();
        try {
          var hist = JSON.parse(localStorage.getItem("mintcrawl-history") || "[]");
          hist.unshift({ tool: tool, target: body.url || body.query || (body.urls || []).length + " urls",
            at: new Date().toISOString() });
          localStorage.setItem("mintcrawl-history", JSON.stringify(hist.slice(0, 20)));
        } catch (_) {}
      })
      .catch(function (err) {
        resultBox.hidden = true;
        errorBox.hidden = false;
        errorBox.textContent = "⚠ " + err.message;
      })
      .finally(function () {
        runBtn.disabled = false;
        runBtn.innerHTML = 'Run <span aria-hidden="true">→</span>';
      });
  });
})();
