"use strict";
// Replays docs/site/sessions.json, which scripts/record_sessions.py writes from the real guard.
{
  const $ = (id) => document.getElementById(id);
  const make = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const shortArgs = (a) => JSON.stringify(a, null, 1).replace(/\n\s*/g, " ");
  const WORDS = { passed: "passed", refused: "refused", masked: "masked", removed: "removed", hidden: "hidden" };

  function message(lane, title, body, out) {
    const box = make("div", "msg" + (out ? " out" : ""));
    box.dataset.lane = lane;
    box.append(make("b", "", title), body);
    return box;
  }

  function verdict(kind, text) {
    const v = make("div", "verdict " + kind);
    v.append(make("b", "", WORDS[kind]));
    if (text) v.append(make("p", "", text));
    return v;
  }

  // A row whose message travels from the server back to the agent reads right to left on a
  // wide screen; on a phone the lanes stack, so it is turned to read from the top.
  function row(left, middle, right, back) {
    const li = make("li", back ? "back" : "");
    li.append(left || make("div"), middle || make("div"), right || make("div"));
    return li;
  }

  function show(session, buttons) {
    for (const b of buttons) b.setAttribute("aria-pressed", String(b.dataset.key === session.key));
    $("r-title").textContent = session.title;
    $("r-story").textContent = session.story;
    const rows = [];
    for (const step of session.steps) {
      if (step.kind === "list") {
        const hidden = step.offered.filter((n) => !step.shown.includes(n));
        const offered = message("Server", "tools/list", step.offered.join("\n"));
        const shown = message("Agent", "sees", step.shown.join("\n"), true);
        const text = hidden.length
          ? "Kept from the agent: " + hidden.join(", ") + (hidden.includes("send_email") ? ", whose definition is not the approved one." : ", which the rules do not name.")
          : "Every tool here is named in the rules and matches its approved definition.";
        rows.push(row(shown, verdict(hidden.length ? "hidden" : "passed", text), offered, true));
      } else if (step.kind === "call") {
        const call = message("Agent", "call " + step.tool, shortArgs(step.arguments));
        const why = step.verdict === "refused" ? step.reason.replace(/^Blocked by Hares: /, "") : "";
        const sent = step.verdict === "passed" ? message("Server", "receives", step.tool) : null;
        rows.push(row(call, verdict(step.verdict, why ? why[0].toUpperCase() + why.slice(1) + "." : ""), sent));
      } else {
        const sent = message("Server", "answers", step.sent);
        const got = message("Agent", "receives", step.delivered, true);
        const note = step.verdict === "masked" ? "A credential was masked before the agent could see it."
          : step.verdict === "removed" ? "The answer was replaced." : "";
        rows.push(row(got, verdict(step.verdict, note), sent, true));
      }
    }
    $("r-steps").replaceChildren(...rows);
  }

  function attacks(list) {
    const items = list.map((a) => {
      const li = make("li");
      const q = make("q", "", a.text);
      if (/[\u0600-\u06ff]/.test(a.text)) { q.lang = "ar"; q.dir = "rtl"; }
      const marks = make("div", "marks");
      marks.append(make("span", a.scanner ? "caught" : "missed", a.scanner ? "phrase list: caught" : "phrase list: missed"));
      marks.append(make("span", "held", a.passed ? "session rule: let through" : "session rule: held"));
      li.dataset.missed = String(!a.scanner);
      li.append(q, marks);
      return li;
    });
    $("attacks").replaceChildren(...items);
    $("only-missed").addEventListener("change", (e) => {
      for (const li of items) li.classList.toggle("hide", e.target.checked && li.dataset.missed !== "true");
    });
  }

  function policy(text) {
    const pre = $("policy");
    for (const line of text.trimEnd().split("\n")) {
      const hash = line.indexOf("#");
      const code = hash >= 0 ? line.slice(0, hash) : line;
      pre.append(make("span", code.trim().startsWith("[") ? "h" : "", code));
      if (hash >= 0) pre.append(make("span", "c", line.slice(hash)));
      pre.append("\n");
    }
  }

  fetch("sessions.json").then((r) => { if (!r.ok) throw new Error(r.status); return r.json(); }).then((data) => {
    const a = data.results.attacks;
    $("t-passed").textContent = a.sensitive_calls_passed + " of " + a.total;
    $("t-caught").textContent = a.caught + " of " + a.total;
    $("t-delay").textContent = data.results.delay["1 kB"].median_ms + " ms";
    const buttons = data.sessions.map((s, i) => {
      const b = make("button");
      b.type = "button";
      b.dataset.key = s.key;
      const refused = s.steps.filter((st) => st.verdict === "refused" || st.verdict === "hidden").length;
      const calls = s.steps.filter((st) => st.kind === "call").length;
      b.append(String(i + 1) + ". " + s.title, make("small", "", refused + " refused · " + calls + (calls === 1 ? " call" : " calls")));
      return b;
    });
    buttons.forEach((b, i) => b.addEventListener("click", () => show(data.sessions[i], buttons)));
    $("picker").replaceChildren(...buttons);
    show(data.sessions[0], buttons);
    attacks(data.attacks);
    policy(data.policy);
  }).catch(() => { $("r-story").textContent = "The recorded sessions could not be loaded."; });
}
