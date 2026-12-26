// MintCrawl owner admin (hidden page; key kept in sessionStorage only)
(function () {
  "use strict";
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  var keyInput = document.getElementById("adminKey");
  var msg = document.getElementById("adminMsg");
  keyInput.value = sessionStorage.getItem("mc-admin-key") || "";
  function api(path, body) {
    return fetch(path, { method: body ? "POST" : "GET",
      headers: { "Content-Type": "application/json", "x-admin-key": keyInput.value.trim() },
      body: body ? JSON.stringify(body) : undefined })
      .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, d: d }; }); });
  }
  function load() {
    msg.textContent = "Loading…";
    api("/api/admin/overview").then(function (res) {
      if (!res.ok) { msg.textContent = "⚠ " + ((res.d.error && res.d.error.message) || "Not authorised."); return; }
      sessionStorage.setItem("mc-admin-key", keyInput.value.trim());
      msg.textContent = "";
      document.getElementById("adminContent").hidden = false;
      var d = res.d;
      document.getElementById("adminTotals").textContent =
        d.totals.users + " users · " + d.totals.payments + " payment claims · " + d.totals.messages + " messages";
      document.getElementById("adminPayments").innerHTML = d.payments.length ? d.payments.map(function (p) {
        return '<div class="key-row"><div><strong>' + esc(p.plan) + '</strong> · ' + esc(p.method) +
          ' · <code>' + esc(p.txid) + '</code><br>' + esc(p.email) +
          (p.sender ? ' · sender ' + esc(p.sender) : '') + '<br><span class="fine-print">' +
          new Date(p.at).toLocaleString() + ' · ' + esc(p.status) + '</span></div>' +
          (p.status === "pending"
            ? '<span><button class="mini-btn approve" data-id="' + esc(p.id) + '">Approve</button> ' +
              '<button class="mini-btn reject" data-id="' + esc(p.id) + '">Reject</button></span>' : '') +
          '</div>';
      }).join("") : '<p class="fine-print">No payment claims yet.</p>';
      document.querySelectorAll(".approve,.reject").forEach(function (b) {
        b.addEventListener("click", function () {
          var action = b.classList.contains("approve") ? "approve" : "reject";
          if (!confirm(action + " this payment claim?")) return;
          api("/api/admin/" + action, { id: b.dataset.id }).then(load);
        });
      });
      document.getElementById("adminResets").innerHTML = d.resetRequests.length
        ? d.resetRequests.map(function (e) { return '<div class="key-row"><span>' + esc(e) + '</span></div>'; }).join("")
        : '<p class="fine-print">No pending reset requests.</p>';
      document.getElementById("adminMessages").innerHTML = d.messages.length ? d.messages.map(function (m) {
        return '<div class="key-row"><div><strong>' + esc(m.name || "(no name)") + '</strong> · ' + esc(m.email) +
          '<br>' + esc(m.message) + '<br><span class="fine-print">' + new Date(m.at).toLocaleString() + '</span></div></div>';
      }).join("") : '<p class="fine-print">No messages yet.</p>';
      document.getElementById("adminUsers").innerHTML = d.users.length ? d.users.map(function (u) {
        return '<div class="key-row"><div>' + esc(u.email) + '<br><span class="fine-print">' + u.planLabel +
          ' · ' + u.creditsUsed + '/' + u.creditsTotal + ' credits · ' + u.keys + ' keys</span></div></div>';
      }).join("") : '<p class="fine-print">No users yet.</p>';
    }).catch(function () { msg.textContent = "⚠ Network error."; });
  }
  document.getElementById("adminLoad").addEventListener("click", load);
  document.getElementById("resetForm").addEventListener("submit", function (e) {
    e.preventDefault();
    var out = document.getElementById("resetMsg");
    api("/api/admin/reset-link", { email: document.getElementById("resetEmail").value })
      .then(function (res) {
        out.textContent = res.ok
          ? "Reset link (send it to the user yourself, expires in 1 hour): " + res.d.resetUrl
          : "⚠ " + ((res.d.error && res.d.error.message) || "Failed.");
      });
  });
  if (keyInput.value) load();
})();
