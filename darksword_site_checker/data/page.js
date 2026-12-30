"use strict";
(function () {
  const form = document.getElementById("form"), input = document.getElementById("url");
  const go = document.getElementById("go"), out = document.getElementById("out"), bot = document.getElementById("bot");
  let widget = null;

  // Everything from a scan is added as text, never as HTML, because the scanned site is not trusted.
  function add(parent, tag, text, cls) {
    const e = document.createElement(tag);
    if (text) e.textContent = text;
    if (cls) e.className = cls;
    parent.appendChild(e);
    return e;
  }

  const WORDS = {
    "match": ["Needs urgent investigation",
      "This site shows signs that match a known attack. This can be a false alarm, so have someone confirm it before you tell customers."],
    "review": ["Something unusual, worth a look",
      "Nothing matched a known attack, but something here is unusual. There is often an innocent cause, such as an advertising script."],
    "nothing-found": ["No known signs found",
      "We found no known signs of this attack on the pages we read. That does not prove the site is safe. Attackers change their methods, and can show the code only to some visitors."],
    "not-checked": ["We could not check this site",
      "No page could be read, so there is no result. The site may be offline, or it may block automated visits. Check the spelling and try again."]
  };
  const STEPS = [
    "Do not open any address listed above.",
    "Ask whoever looks after your website to save a copy of the page, its files and the server logs.",
    "Find what added the code. It may be a changed file, a plugin or an outside script.",
    "Remove it, then change your website passwords.",
    "Tell visitors to update their iPhones."
  ];

  function talk(box, text) {
    const t = add(box, "div", "", "talk");
    add(t, "p", text);
    const a = add(add(t, "p"), "a", "Book a free call", "cta");
    a.href = out.dataset.contact;
    a.target = "_blank";
    a.rel = "noopener";
  }

  function show(r) {
    const words = WORDS[r.verdict] || WORDS["not-checked"];
    const box = add(out, "section", "", "result " + r.verdict);
    add(box, "h2", words[0]);
    add(box, "p", r.site, "small");
    add(box, "p", words[1]);
    if (r.findings.length) {
      add(box, "h3", "What we found");
      const list = add(box, "ul");
      r.findings.forEach(function (f) {
        const li = add(list, "li", (f.level === "match" ? "Matches a known attack: " : "Unusual: ") + f.detail);
        add(li, "span", "Found in " + f.where, "where");
        if (f.source) {
          const a = add(li, "a", "Read the published report", "where");
          a.href = f.source; a.target = "_blank"; a.rel = "noopener noreferrer";
        }
      });
      if (r.more_findings) add(box, "p", "And " + r.more_findings + " more.");
    }
    if (r.verdict === "match") {
      add(box, "h3", "What to do now");
      const steps = add(box, "ol");
      STEPS.forEach(function (s) { add(steps, "li", s); });
    }
    if (r.verdict !== "not-checked") add(box, "p", "Pages read: " + r.pages + ". Scripts read: " + r.scripts + ".", "small");
    if (r.not_checked_count) {
      const d = add(box, "details");
      add(d, "summary", "What we could not check (" + r.not_checked_count + ")");
      const list = add(d, "ul", "", "small");
      r.not_checked.forEach(function (n) { add(list, "li", n.address + ": " + n.reason); });
    }
    talk(box, r.verdict === "match" || r.verdict === "review"
      ? "Not sure what this means? Ron can go through the result with you."
      : "Want to talk about keeping your website and business safe?");
  }

  if (bot.dataset.key) {
    window.botReady = function () { widget = window.turnstile.render(bot, { sitekey: bot.dataset.key }); };
    const s = document.createElement("script");
    s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=botReady";
    document.head.appendChild(s);
  }

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    go.disabled = true;
    out.replaceChildren();
    add(out, "p", "Checking. This can take up to a minute.");
    let answer = {}, ok = false;
    try {
      const token = widget !== null ? window.turnstile.getResponse(widget) : "";
      const r = await fetch("check", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: input.value, token: token }) });
      answer = await r.json();
      ok = r.ok;
    } catch (e) {
      answer = { error: "The checker could not be reached. Please try again." };
    }
    out.replaceChildren();
    if (ok) show(answer); else add(out, "p", answer.error || "Something went wrong. Please try again.");
    if (widget !== null) window.turnstile.reset(widget);
    go.disabled = false;
  });
})();
