// MintCrawl dashboard
(function () {
  "use strict";
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function load() {
    fetch("/api/dashboard").then(function (r) {
      if (r.status === 401) { location.href = "login.html"; throw new Error("login"); }
      return r.json();
    }).then(function (d) {
      document.getElementById("dashLoading").hidden = true;
      document.getElementById("dashContent").hidden = false;
      var u = d.user;
      document.getElementById("dashPlan").textContent = u.planLabel + " plan";
      document.getElementById("dashCreditsLeft").textContent = u.creditsLeft.toLocaleString();
      document.getElementById("dashMeter").style.width =
        Math.min(100, Math.round(u.creditsUsed / u.creditsTotal * 100)) + "%";
      document.getElementById("dashCreditsNote").textContent =
        u.creditsUsed.toLocaleString() + " of " + u.creditsTotal.toLocaleString() +
        " credits used this month" + (u.planUntil ? " · plan until " + new Date(u.planUntil).toLocaleDateString() : "");
      document.getElementById("dashEmail").textContent = u.email;
      document.getElementById("dashSince").textContent = u.memberSince ?
        "Member since " + new Date(u.memberSince).toLocaleDateString() : "";
      var kl = document.getElementById("keyList");
      kl.innerHTML = d.keys.length ? d.keys.map(function (k) {
        return '<div class="key-row"><div><strong>' + esc(k.name) + '</strong><br><code>' + esc(k.prefix) +
          '</code> <span class="fine-print">created ' + new Date(k.created).toLocaleDateString() + '</span></div>' +
          '<button class="mini-btn revoke" data-id="' + esc(k.id) + '" type="button">Revoke</button></div>';
      }).join("") : '<p class="fine-print">No API keys yet. Create one below.</p>';
      kl.querySelectorAll(".revoke").forEach(function (b) {
        b.addEventListener("click", function () {
          if (!confirm("Revoke this key? Apps using it will stop working.")) return;
          fetch("/api/keys/revoke", { method: "POST",
            headers: { "Content-Type": "application/json", "x-mc-client": "web" },
            body: JSON.stringify({ id: b.dataset.id }) }).then(load);
        });
      });
      var hb = document.getElementById("historyBody");
      hb.innerHTML = d.history.map(function (h) {
        return "<tr><td>" + new Date(h.at).toLocaleString() + "</td><td>" + esc(h.tool) +
          "</td><td><code>" + esc(h.target) + "</code></td><td>" + h.credits + "</td></tr>";
      }).join("");
      document.getElementById("historyEmpty").hidden = d.history.length > 0;
    }).catch(function (e) { if (e.message !== "login")
      document.getElementById("dashLoading").textContent = "Could not load dashboard. Refresh to retry."; });
  }
  document.getElementById("keyForm").addEventListener("submit", function (e) {
    e.preventDefault();
    var msg = document.getElementById("keyMsg");
    fetch("/api/keys", { method: "POST",
      headers: { "Content-Type": "application/json", "x-mc-client": "web" },
      body: JSON.stringify({ name: document.getElementById("keyName").value }) })
      .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, d: d }; }); })
      .then(function (res) {
        if (!res.ok) { msg.textContent = "⚠ " + ((res.d.error && res.d.error.message) || "Failed."); return; }
        msg.textContent = "✓ " + res.d.note;
        document.getElementById("newKey").textContent = res.d.key;
        document.getElementById("newKeyBox").hidden = false;
        document.getElementById("keyName").value = "";
        load();
      });
  });
  document.getElementById("logoutBtn").addEventListener("click", function () {
    fetch("/api/auth/logout", { method: "POST", headers: { "x-mc-client": "web" } })
      .then(function () { location.href = "index.html"; });
  });
  load();
})();
