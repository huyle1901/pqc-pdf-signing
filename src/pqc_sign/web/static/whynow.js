// PQC Notary — the "Why now" opening timeline. Plain script; data comes from /static/whynow.json.
"use strict";

function renderTimeline(entries) {
  const list = $("#timeline");
  list.replaceChildren();
  let year = null;
  let inner = null;
  for (const e of entries) {
    const y = e.date.slice(0, 4);
    if (y !== year) {
      year = y;
      inner = el("ol", { class: "tl-entries" });
      list.append(el("li", { class: "tl-year" }, el("h3", { text: y }), inner));
    }
    const head = el("div", { class: "tl-head" },
      el("time", { class: "tl-date", datetime: e.date, text: e.date }),
      el("h4", { class: "tl-title", text: e.title }));
    if (e.confidence === "secondary") head.append(el("span", { class: "tl-tag", text: "secondary source" }));
    inner.append(el("li", { class: "tl-entry" },
      head,
      el("p", { class: "tl-detail", text: e.detail }),
      el("p", { class: "tl-source" }, document.createTextNode(`${e.source.name}: `), el("cite", { text: e.source.id_or_url_text }))));
  }
}

async function initWhyNow() {
  $("#start-demo").addEventListener("click", () => switchView("demo"));
  try {
    renderTimeline(await api("GET", "/static/whynow.json"));
  } catch (err) {
    $("#timeline").replaceChildren(el("li", { class: "error", text: `Could not load the timeline: ${err.message}` }));
  }
}

initWhyNow();
