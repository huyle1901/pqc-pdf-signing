// PQC Notary — the one SVG chart helper of the Results view. Plain script, no dependencies.
// A chart is declared as data: axes, and marks whose shapes are in data units. This file turns
// that into a figure drawn at the width of its box: scales and ticks, axes with their titles,
// points and bars, overlay lines, legend, one readout for the focused or hovered mark, and a
// table built from the same marks. Every chart of the view goes through Charts.render.
"use strict";

const Charts = (() => {
  const live = new Map(); // host -> chart state; redrawn on resize, stage mode and font load
  const measureCtx = document.createElement("canvas").getContext("2d");
  const SAMPLE_TEXT = "SAMPLE DATA — not measurements";
  const READOUT_HINT = "Hover a mark, or Tab to the chart and use the arrow keys, to read its values here.";

  const finite = (v) => typeof v === "number" && Number.isFinite(v);
  const px = (v) => String(Math.round(v * 10) / 10);
  const clean = (v) => Number(v.toPrecision(12));

  function textWidth(text, font) {
    measureCtx.font = font;
    return measureCtx.measureText(text).width;
  }

  // ---------------------------------------------------------------- scales

  function niceStep(span, count) {
    const raw = span / Math.max(count, 1);
    const mag = 10 ** Math.floor(Math.log10(raw));
    const f = raw / mag;
    return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * mag;
  }

  // Linear scale with round ticks; the domain starts at zero unless the axis says otherwise.
  function linearScale(values, axis, r0, r1, minGap) {
    let lo = Math.min(...values, axis.min ?? (axis.zero === false ? Infinity : 0));
    let hi = Math.max(...values, axis.max ?? -Infinity);
    if (!finite(lo) || !finite(hi)) { lo = 0; hi = 1; }
    if (hi === lo) hi = lo === 0 ? 1 : lo + Math.abs(lo) * 0.1;
    const count = Math.max(2, Math.floor(Math.abs(r1 - r0) / minGap));
    const step = niceStep(hi - lo, count);
    lo = clean(Math.floor(lo / step) * step);
    hi = clean(Math.ceil(hi / step) * step);
    const ticks = [];
    for (let i = 0; lo + i * step <= hi + step / 2; i += 1) ticks.push(clean(lo + i * step));
    const map = (v) => r0 + ((v - lo) / (hi - lo)) * (r1 - r0);
    return { type: "linear", lo, hi, ticks, map, base: Math.max(lo, 0) };
  }

  // Log scale over whole decades; 2 and 5 ticks are added when a decade has room for them.
  function logScale(values, axis, r0, r1, minGap) {
    const pos = values.filter((v) => v > 0);
    if (!pos.length) pos.push(1, 10);
    const a = Math.floor(Math.log10(Math.min(...pos, axis.min ?? Infinity)));
    const b = Math.max(Math.ceil(Math.log10(Math.max(...pos, axis.max ?? -Infinity))), a + 1);
    const map = (v) => r0 + ((Math.log10(v) - a) / (b - a)) * (r1 - r0);
    const perDecade = Math.abs(r1 - r0) / (b - a);
    const steps = perDecade >= minGap * 3 ? [1, 2, 5] : [1];
    const every = perDecade >= minGap ? 1 : Math.ceil(minGap / perDecade);
    const ticks = [];
    for (let e = a; e <= b; e += 1) {
      for (const m of steps) {
        if (m === 1 && (e - a) % every !== 0) continue;
        const v = clean(m * 10 ** e);
        if (v <= 10 ** b) ticks.push(v);
      }
    }
    return { type: "log", lo: 10 ** a, hi: 10 ** b, ticks, map, base: 10 ** a };
  }

  function bandScale(categories, r0, r1, padding = 0.2) {
    const step = (r1 - r0) / Math.max(categories.length, 1);
    const index = new Map(categories.map((c, i) => [String(c), i]));
    return {
      type: "band", categories, step, width: step * (1 - padding), index,
      start: (c) => r0 + index.get(String(c)) * step + (step * padding) / 2,
      centre: (c) => r0 + index.get(String(c)) * step + step / 2,
    };
  }

  function makeScale(axis, values, r0, r1, minGap) {
    if (axis.type === "log") return logScale(values, axis, r0, r1, minGap);
    return linearScale(values, axis, r0, r1, minGap);
  }

  // ---------------------------------------------------------------- validity

  // A mark is drawn only if every number of every shape can be placed: no null, NaN or
  // infinity, nothing outside the band categories, nothing at or below zero on a log axis.
  function invalidReason(mark, plot, cats) {
    const ok = (v, axis) => finite(v) && (axis.type !== "log" || v > 0);
    for (const s of mark.shapes) {
      if (s.type === "point") {
        if (!ok(s.x, plot.x) || !ok(s.y, plot.y)) {
          const both = [s.x, s.y].every(finite);
          return both ? "log" : "missing";
        }
      } else {
        const valueAxis = plot.x.type === "band" ? plot.y : plot.x;
        if (!cats.index.has(String(s.cat))) return "missing";
        if (!ok(s.to, valueAxis) || !(s.from === undefined || ok(s.from, valueAxis))) {
          return finite(s.to) ? "log" : "missing";
        }
      }
    }
    return null;
  }

  // ---------------------------------------------------------------- drawing

  function shapeNode(kind, x, y, r, attrs) {
    if (kind === "square") {
      return svgEl("rect", { x: px(x - r), y: px(y - r), width: px(r * 2), height: px(r * 2), ...attrs });
    }
    if (kind === "diamond") {
      const d = r * 1.25;
      return svgEl("polygon", { points: [[x, y - d], [x + d, y], [x, y + d], [x - d, y]].map((p) => p.map(px).join(",")).join(" "), ...attrs });
    }
    if (kind === "triangle") {
      const d = r * 1.3;
      return svgEl("polygon", { points: [[x, y - d], [x + d, y + d * 0.75], [x - d, y + d * 0.75]].map((p) => p.map(px).join(",")).join(" "), ...attrs });
    }
    return svgEl("circle", { cx: px(x), cy: px(y), r: px(r), ...attrs });
  }

  function overlaps(a, list) {
    return list.some((b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h);
  }

  // Draws one plot at `width` CSS pixels (the viewBox matches, so text keeps its CSS size).
  function drawPlot(plot, marks, width, fs, family) {
    const font = `${fs}px ${family}`;
    const boldFont = `600 ${fs}px ${family}`;
    const xBand = plot.x.type === "band";
    const yBand = plot.y.type === "band";
    const xFmt = plot.x.tickFmt || fmtCompact;
    const yFmt = plot.y.tickFmt || fmtCompact;
    const gap = fs * 0.5;
    const xs = [];
    const ys = [];
    for (const m of marks) {
      for (const s of m.shapes) {
        if (s.type === "point") { xs.push(s.x); ys.push(s.y); }
        else (xBand ? ys : xs).push(s.to, s.from ?? 0);
      }
    }
    for (const o of plot.overlays || []) for (const [x, y] of o.points) { xs.push(x); ys.push(y); }

    let height;
    let left;
    let top;
    let right;
    let bottom;
    let x;
    let y;
    let rows = null;
    const cats = yBand ? plot.y.categories : xBand ? plot.x.categories : null;

    if (yBand) {
      // Horizontal bars: category names sit left of their bars when they take under a third of
      // the width, and above them otherwise, so narrow screens keep the full width for bars.
      const slots = plot.y.slots || 1;
      const catW = Math.max(0, ...cats.map((c) => textWidth(String(c), boldFont)));
      const side = catW + gap * 2 <= width * 0.32;
      const labelH = side ? 0 : fs * 1.4;
      const slotH = Math.max(fs * 1.05, 14);
      const rowH = labelH + slots * slotH + fs * (side ? 0.45 : 0.55);
      const valueW = Math.max(0, ...marks.map((m) => (m.valueText ? textWidth(m.valueText, font) : 0)));
      top = fs * 0.2;
      left = side ? catW + gap * 2 : 2;
      right = valueW + gap + 2;
      bottom = fs * 3.1;
      height = top + cats.length * rowH + bottom;
      x = makeScale(plot.x, xs, left, width - right, fs * 5.5);
      rows = { labelH, slotH, rowH, slots, side };
      y = {
        type: "band", index: new Map(cats.map((c, i) => [String(c), i])),
        rowTop: (c) => top + y.index.get(String(c)) * rowH,
      };
    } else {
      top = fs * 1.9;
      bottom = fs * 3.1;
      right = fs * 0.9;
      const ratio = typeof plot.aspect === "function" ? plot.aspect(width) : plot.aspect || 0.6;
      height = Math.min(Math.max(width * ratio, fs * (plot.minRows || 15)), fs * (plot.maxRows || 30));
      y = makeScale(plot.y, ys, height - bottom, top, fs * 2.6);
      const tickW = Math.max(...y.ticks.map((t) => textWidth(yFmt(t), font)));
      left = tickW + gap * 1.5;
      x = xBand ? bandScale(cats, left, width - right, 0.18) : makeScale(plot.x, xs, left, width - right, fs * 5.5);
    }
    const plotBottom = height - bottom;

    const svg = svgEl("svg", {
      viewBox: `0 0 ${px(width)} ${px(height)}`, width: px(width), height: px(height),
      role: "group", "aria-label": plot.caption, "font-size": px(fs), class: "chart-svg",
    });
    const axes = svgEl("g", { "aria-hidden": "true" });
    svg.append(axes);

    // gridlines and tick labels of the value axes
    if (!xBand) {
      for (const t of x.ticks) {
        const sx = x.map(t);
        axes.append(svgEl("line", { class: "grid", x1: px(sx), x2: px(sx), y1: px(top), y2: px(plotBottom) }));
        const anchor = sx - left < 20 ? "start" : width - right - sx < 20 ? "end" : "middle";
        axes.append(svgEl("text", { class: "tick", x: px(sx), y: px(plotBottom + fs * 1.25), "text-anchor": anchor, text: xFmt(t) }));
      }
    }
    if (!yBand) {
      for (const t of y.ticks) {
        const sy = y.map(t);
        axes.append(svgEl("line", { class: "grid", x1: px(left), x2: px(width - right), y1: px(sy), y2: px(sy) }));
        axes.append(svgEl("text", { class: "tick", x: px(left - gap), y: px(sy + fs * 0.35), "text-anchor": "end", text: yFmt(t) }));
      }
      axes.append(svgEl("text", { class: "axis-title", x: "0", y: px(fs * 1.05), text: plot.y.label }));
    }
    if (xBand) {
      // label every n-th category so the labels never collide; the first one is always shown
      const every = [1, 2, 5, 10, 20, 50].find((n) => n * x.step >= fs * 2.4) || 100;
      cats.forEach((c, i) => {
        if (i % every !== 0 && i !== 0) return;
        axes.append(svgEl("text", { class: "tick", x: px(x.centre(c)), y: px(plotBottom + fs * 1.25), "text-anchor": "middle", text: xFmt(c) }));
      });
    }
    axes.append(svgEl("line", { class: "axis", x1: px(left), x2: px(width - right), y1: px(plotBottom), y2: px(plotBottom) }));
    if (!xBand || !yBand) {
      axes.append(svgEl("text", { class: "axis-title", x: px(width - right), y: px(height - fs * 0.35), "text-anchor": "end", text: plot.x.label }));
    }
    if (!yBand) {
      axes.append(svgEl("line", { class: "axis", x1: px(left), x2: px(left), y1: px(top), y2: px(plotBottom) }));
    } else {
      const sx = x.map(x.base);
      axes.append(svgEl("line", { class: "axis", x1: px(sx), x2: px(sx), y1: px(top), y2: px(plotBottom) }));
    }

    // marks
    const nodes = [];
    const pointBoxes = [];
    const labelled = [];
    const r = Math.max(5, fs * 0.36);
    const layer = svgEl("g", { class: "marks" });
    if (yBand) {
      for (const c of cats) {
        const at = rows.side
          ? { x: px(left - gap), y: px(y.rowTop(c) + (rows.slots * rows.slotH * 0.8) / 2 + fs * 0.34), "text-anchor": "end" }
          : { x: px(left), y: px(y.rowTop(c) + rows.labelH * 0.78) };
        axes.append(svgEl("text", { class: "cat", ...at, text: String(c) }));
      }
    }
    for (const m of marks) {
      const g = svgEl("g", { class: "mark", tabindex: "-1", role: "img", "aria-label": m.readout });
      for (const [k, v] of Object.entries(m.data || {})) g.dataset[k] = String(v);
      const hit = svgEl("rect", { class: "hit" });
      g.append(hit);
      const box = { x0: Infinity, x1: -Infinity, y0: Infinity, y1: -Infinity };
      const grow = (a, b, c, d) => {
        box.x0 = Math.min(box.x0, a); box.x1 = Math.max(box.x1, b);
        box.y0 = Math.min(box.y0, c); box.y1 = Math.max(box.y1, d);
      };
      for (const s of m.shapes) {
        const attrs = { class: `shape ${s.cls || ""}`.trim() };
        if (s.color) attrs.style = `fill:${s.color}`;
        if (s.type === "point") {
          const sx = x.map(s.x);
          const sy = y.map(s.y);
          g.append(shapeNode(s.shape, sx, sy, r, attrs));
          grow(sx - r * 2, sx + r * 2, sy - r * 2, sy + r * 2);
          pointBoxes.push({ x: sx - r, y: sy - r, w: r * 2, h: r * 2 });
          if (m.text) labelled.push({ text: m.text, sx, sy, own: pointBoxes.length - 1 });
        } else if (yBand) {
          const size = s.size ?? 1;
          const slotTop = y.rowTop(s.cat) + rows.labelH + (s.slot || 0) * rows.slotH;
          const h = rows.slotH * 0.8 * size;
          const by = slotTop + (rows.slotH * 0.8 - h) / 2;
          const x0 = x.map(s.from ?? x.base);
          const x1 = x.map(s.to);
          g.append(svgEl("rect", { ...attrs, x: px(Math.min(x0, x1)), y: px(by), width: px(Math.max(Math.abs(x1 - x0), 1)), height: px(h), rx: "1.5" }));
          grow(rows.side ? 0 : left, width - 2, slotTop - 1, slotTop + rows.slotH * 0.8 + 1);
          if (m.valueText && s.value) {
            g.append(svgEl("text", { class: "value", x: px(Math.max(x0, x1) + gap * 0.6), y: px(by + h / 2 + fs * 0.34), text: m.valueText }));
          }
        } else {
          const bx = x.start(s.cat);
          const y0 = y.map(s.from ?? y.base);
          const y1 = y.map(s.to);
          const w = x.width;
          g.append(svgEl("rect", { ...attrs, x: px(bx), y: px(Math.min(y0, y1)), width: px(Math.max(w, 1)), height: px(Math.max(Math.abs(y0 - y1), s.to > 0 ? 1 : 0)), rx: w > 6 ? "1.5" : "0" }));
          grow(bx - (x.step - w) / 2, bx + w + (x.step - w) / 2, top, plotBottom);
        }
      }
      for (const [k, v] of [["x", box.x0], ["y", box.y0], ["width", box.x1 - box.x0], ["height", box.y1 - box.y0]]) {
        hit.setAttribute(k, px(v));
      }
      layer.append(g);
      nodes.push(g);
    }

    for (const o of plot.overlays || []) {
      const pts = o.points.filter(([px_, py]) => finite(px_) && finite(py) && (plot.y.type !== "log" || py > 0));
      const at = ([vx, vy]) => [xBand ? x.centre(vx) : x.map(vx), y.map(vy)];
      const g = svgEl("g", { class: `overlay ${o.cls || ""}`.trim(), "aria-hidden": "true" });
      g.append(svgEl("polyline", { points: pts.map((p) => at(p).map(px).join(",")).join(" ") }));
      if (o.dots) for (const p of pts) { const [cx, cy] = at(p); g.append(svgEl("circle", { cx: px(cx), cy: px(cy), r: px(Math.max(2.5, fs * 0.17)) })); }
      layer.append(g);
    }
    svg.append(layer);

    // Point labels. Every mark gets one: candidate positions are tried in a fixed order (right,
    // left, above, below, the four corners, then rings of offset positions joined to the mark by a
    // short leader line) and the first that touches no other label or mark and lies inside the
    // plot wins. When none is free the least-overlapping candidate is used, again with a leader.
    const taken = [];
    const labels = svgEl("g", { class: "point-labels", "aria-hidden": "true" });
    const area = (a, b) => Math.max(0, Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x))
      * Math.max(0, Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y));
    const inside = (o, w, h) => o.x >= left + 2 && o.x + w <= width - 2 && o.y >= 0 && o.y + h <= plotBottom;
    for (const l of labelled) {
      const w = textWidth(l.text, boldFont);
      const h = fs * 1.2;
      const others = [...pointBoxes.filter((_, i) => i !== l.own), ...taken];
      const direct = [
        { x: l.sx + r + 4, y: l.sy - h / 2, anchor: "start" },
        { x: l.sx - r - 4 - w, y: l.sy - h / 2, anchor: "end" },
        { x: l.sx - w / 2, y: l.sy - r - 3 - h, anchor: "middle" },
        { x: l.sx - w / 2, y: l.sy + r + 3, anchor: "middle" },
        { x: l.sx + r + 2, y: l.sy - r - h, anchor: "start" },
        { x: l.sx + r + 2, y: l.sy + r, anchor: "start" },
        { x: l.sx - r - 2 - w, y: l.sy - r - h, anchor: "end" },
        { x: l.sx - r - 2 - w, y: l.sy + r, anchor: "end" },
      ];
      const offset = [];
      for (let ring = 1; ring <= 14; ring++) {
        const d = r + h * (0.6 + ring * 0.9);
        for (let k = 0; k < 16; k++) {
          const ang = (k * Math.PI) / 8;
          const cx = l.sx + Math.cos(ang) * (d + w / 2 * Math.abs(Math.cos(ang)));
          const cy = l.sy + Math.sin(ang) * (d + h / 2);
          offset.push({ x: cx - w / 2, y: cy - h / 2, anchor: "middle", leader: true });
        }
      }
      const free = (o) => inside(o, w, h) && !overlaps({ x: o.x - 1, y: o.y - 1, w: w + 2, h: h + 2 }, others);
      let fit = [...direct, ...offset].find(free);
      if (!fit) {
        let best = Infinity;
        for (const o of [...direct, ...offset]) {
          const c = { ...o, x: Math.min(Math.max(o.x, left + 2), width - 2 - w), y: Math.min(Math.max(o.y, 0), plotBottom - h), leader: true };
          const cost = others.reduce((sum, t) => sum + area({ x: c.x, y: c.y, w, h }, t), 0);
          if (cost < best) { best = cost; fit = c; }
        }
      }
      taken.push({ x: fit.x, y: fit.y, w, h });
      if (fit.leader) {
        const ex = Math.min(Math.max(l.sx, fit.x), fit.x + w);
        const ey = Math.min(Math.max(l.sy, fit.y), fit.y + h);
        const len = Math.hypot(ex - l.sx, ey - l.sy) || 1;
        labels.append(svgEl("line", {
          class: "point-leader",
          x1: px(l.sx + ((ex - l.sx) / len) * r), y1: px(l.sy + ((ey - l.sy) / len) * r), x2: px(ex), y2: px(ey),
        }));
      }
      const tx = fit.anchor === "start" ? fit.x : fit.anchor === "end" ? fit.x + w : fit.x + w / 2;
      labels.append(svgEl("text", { class: "point-label", x: px(tx), y: px(fit.y + h * 0.8), "text-anchor": fit.anchor, text: l.text }));
    }
    svg.append(labels);
    return { svg, nodes };
  }

  // ---------------------------------------------------------------- figure

  function swatch(item) {
    const s = svgEl("svg", { class: "swatch-svg", viewBox: "0 0 16 16", width: "16", height: "16", "aria-hidden": "true" });
    const style = item.color ? `fill:${item.color}` : undefined;
    if (item.kind === "line") {
      s.append(svgEl("g", { class: `overlay ${item.cls || ""}`.trim() },
        svgEl("polyline", { points: "1,8 15,8" }), svgEl("circle", { cx: "8", cy: "8", r: "2.6" })));
    } else if (item.kind === "point") {
      s.append(shapeNode(item.shape, 8, 8, 5, { class: "shape", ...(style ? { style } : {}) }));
    } else {
      s.append(svgEl("rect", { class: `shape ${item.cls || ""}`.trim(), x: "1", y: item.thin ? "5.5" : "2", width: "14", height: item.thin ? "5" : "12", rx: "1.5", ...(style ? { style } : {}) }));
    }
    return s;
  }

  function skeleton(host, def) {
    const id = `chart-${def.id}`;
    const fig = el("figure", { class: "chart", id, "aria-labelledby": `${id}-title` });
    const st = {
      id: def.id, host, fig, marks: [], rows: [], nodes: [], active: 0, shown: null, shownKey: null, scope: undefined, tableOpen: false, width: 0,
      head: el("div", { class: "chart-head" }),
      title: el("h3", { id: `${id}-title` }),
      sample: el("p", { class: "chart-sample", text: SAMPLE_TEXT }),
      summary: el("p", { class: "chart-summary" }),
      controls: el("div", { class: "chart-controls" }),
      legend: el("ul", { class: "chart-legend", "aria-label": "Legend" }),
      plot: el("div", { class: "chart-plot" }),
      empty: el("p", { class: "chart-empty" }),
      notes: el("div", { class: "chart-note" }),
      readout: el("p", { class: "chart-readout" }),
      toggle: el("button", { type: "button", class: "quiet table-toggle", "aria-expanded": "false", "aria-controls": `${id}-table`, text: "Table view" }),
      tableBox: el("div", { class: "table-wrap chart-table", id: `${id}-table`, tabindex: "0", role: "region" }),
    };
    st.head.append(st.title, st.sample);
    fig.append(st.head, st.summary, st.controls, st.legend, st.plot, st.empty, st.notes, st.readout, st.toggle, st.tableBox);
    host.replaceChildren(fig);

    st.toggle.addEventListener("click", () => {
      st.tableOpen = !st.tableOpen;
      syncTable(st);
    });
    st.plot.addEventListener("focusin", (e) => {
      const i = st.nodes.indexOf(e.target.closest(".mark"));
      if (i >= 0) activate(st, i, false);
    });
    st.plot.addEventListener("pointerover", (e) => {
      const node = e.target.closest && e.target.closest(".mark");
      const i = st.nodes.indexOf(node);
      if (i >= 0) showReadout(st, i);
    });
    st.plot.addEventListener("keydown", (e) => {
      const i = st.nodes.indexOf(e.target.closest && e.target.closest(".mark"));
      if (i < 0) return;
      const last = st.nodes.length - 1;
      const next = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: last }[e.key];
      if (next === undefined) return;
      e.preventDefault();
      activate(st, Math.min(Math.max(next, 0), last), true);
    });
    st.resize = new ResizeObserver(() => {
      if (st.plot.clientWidth !== st.width) requestAnimationFrame(() => draw(st));
    });
    st.resize.observe(st.plot);
    return st;
  }

  function syncTable(st) {
    const can = st.rows.length > 0;
    st.toggle.disabled = !can;
    const open = can && st.tableOpen;
    st.toggle.setAttribute("aria-expanded", String(open));
    st.tableBox.hidden = !open;
  }

  // The readout is plain text, not a live region: a focused mark is announced through its own
  // aria-label, so nothing is announced twice. It keeps showing the last mark through redraws.
  function showReadout(st, i) {
    st.shown = i;
    st.shownKey = st.marks[i].key ?? st.marks[i].label;
    st.nodes.forEach((n, j) => n.classList.toggle("active", j === i));
    st.readout.textContent = st.marks[i].readout;
  }

  // Roving tabindex: the chart is one Tab stop, the arrow keys move between its marks.
  function activate(st, i, focus) {
    st.active = i;
    st.nodes.forEach((n, j) => n.setAttribute("tabindex", j === i ? "0" : "-1"));
    showReadout(st, i);
    if (focus) st.nodes[i].focus();
  }

  function buildTable(st, def) {
    const table = el("table", {},
      el("caption", { class: "sr-only", text: def.title }),
      el("thead", {}, el("tr", {}, ...def.columns.map((c) => el("th", { scope: "col", class: c.num ? "num" : "", text: c.label })))));
    const body = el("tbody");
    for (const m of st.rows) {
      const tr = el("tr", { "data-label": m.label });
      m.row.forEach((cell, j) => {
        const c = def.columns[j];
        tr.append(el(j === 0 ? "th" : "td", { ...(j === 0 ? { scope: "row" } : {}), class: c.num ? "num" : "", text: String(cell) }));
      });
      body.append(tr);
    }
    table.append(body);
    st.tableBox.setAttribute("aria-label", `${def.title}: table view`);
    st.tableBox.replaceChildren(table);
  }

  const SKIP_TEXT = {
    log: "Not plotted, no positive value for a log scale",
    missing: "Not plotted, no value in this run",
  };

  // render(host, def) shows a chart in host, keeping the figure (and the focus on its controls)
  // when host already shows a chart of the same id. def = {id, title, summary, sample, controls,
  // legend, empty, notes, columns, panels: [{key, title, stat, note, plot: {caption, x, y,
  // marks, overlays, aspect}}]}; each mark = {label, noteLabel, readout, row, data, shapes, text, valueText}.
  function render(host, def) {
    let st = live.get(host);
    if (!st || st.id !== def.id) {
      if (st) st.resize.disconnect();
      st = skeleton(host, def);
      live.set(host, st);
    }
    const hadFocus = st.plot.contains(document.activeElement);
    st.def = def;
    st.title.textContent = def.title;
    st.summary.textContent = def.summary;
    st.sample.hidden = !def.sample;
    const controls = def.controls || [];
    if (controls.length !== st.controls.children.length || controls.some((c, i) => st.controls.children[i] !== c)) {
      st.controls.replaceChildren(...controls);
    }
    st.controls.hidden = controls.length === 0;
    st.legend.replaceChildren(...(def.legend || []).map((item) =>
      el("li", {}, swatch(item), el("span", { text: item.label }))));
    st.legend.hidden = !(def.legend || []).length;

    const skipped = { log: [], missing: [] };
    st.panels = (def.empty ? [] : def.panels).map((p) => {
      const cats = p.plot.y.type === "band" || p.plot.x.type === "band"
        ? bandScale((p.plot.y.type === "band" ? p.plot.y : p.plot.x).categories, 0, 1) : { index: new Map() };
      const marks = p.plot.marks.filter((m) => {
        const why = invalidReason(m, p.plot, cats);
        if (why) skipped[why].push(m.noteLabel || m.label);
        return !why;
      });
      return { ...p, marks };
    });
    st.marks = st.panels.flatMap((p) => p.marks);
    st.rows = st.panels.flatMap((p) => p.plot.marks); // the table also lists marks that are not drawn
    st.active = Math.min(st.active, Math.max(st.marks.length - 1, 0));

    const notes = [...(def.notes || [])];
    for (const [why, labels] of Object.entries(skipped)) {
      if (labels.length) notes.push(`${SKIP_TEXT[why]}: ${labels.join(", ")}.`);
    }
    st.notes.replaceChildren(...notes.map((n) => el("p", { text: n })));
    st.notes.hidden = notes.length === 0;

    const empty = def.empty || (st.marks.length === 0 ? "No data for this chart in this run." : "");
    st.empty.textContent = empty;
    st.empty.hidden = !empty;
    st.plot.hidden = Boolean(empty);
    st.readout.hidden = Boolean(empty);
    // the readout follows its mark (by key), not its position; a different run resets it
    if (st.scope !== def.scope) st.shownKey = null;
    st.scope = def.scope;
    st.shown = st.shownKey === null ? -1 : st.marks.findIndex((m) => (m.key ?? m.label) === st.shownKey);
    if (st.shown >= 0) st.readout.textContent = st.marks[st.shown].readout;
    else {
      st.shown = null;
      st.shownKey = null;
      st.readout.textContent = READOUT_HINT;
    }

    st.plot.replaceChildren(...st.panels.map((p) => {
      const box = el("div", { class: "chart-panel", "data-set": p.key });
      if (p.title) box.append(el("h4", { class: "panel-title", text: p.title }));
      if (p.stat) box.append(el("p", { class: "panel-stat", text: p.stat }));
      p.svgBox = el("div", { class: "panel-svg" });
      box.append(p.svgBox);
      if (p.note) box.append(el("p", { class: "panel-note", text: p.note }));
      return box;
    }));
    buildTable(st, def);
    syncTable(st);
    st.width = 0;
    draw(st, hadFocus);
  }

  function draw(st, refocus = false) {
    if (!st.fig.isConnected) return;
    const width = st.plot.clientWidth;
    if (!width) return; // hidden: the resize observer draws it once it has a size
    refocus = refocus || st.plot.contains(document.activeElement);
    st.width = width;
    const style = getComputedStyle(st.plot);
    const fs = parseFloat(style.fontSize);
    st.nodes = [];
    if (!st.marks.length) return;
    for (const p of st.panels) {
      if (!p.marks.length) { p.svgBox.replaceChildren(); continue; }
      const w = p.svgBox.clientWidth || width;
      const { svg, nodes } = drawPlot(p.plot, p.marks, w, fs, style.fontFamily);
      p.svgBox.replaceChildren(svg);
      st.nodes.push(...nodes);
    }
    if (!st.nodes.length) return;
    st.nodes.forEach((n, j) => {
      n.setAttribute("tabindex", j === st.active ? "0" : "-1");
      n.classList.toggle("active", j === st.shown);
    });
    if (refocus) activate(st, st.active, true);
  }

  function redrawAll() {
    for (const [host, st] of live) {
      if (!host.isConnected) { st.resize.disconnect(); live.delete(host); continue; }
      st.width = 0;
      draw(st);
    }
  }

  // Stage mode changes the type scale without changing the box width: redraw on that too.
  new MutationObserver(redrawAll).observe(document.body, { attributes: true, attributeFilter: ["class"] });
  if (document.fonts) document.fonts.ready.then(redrawAll);

  return { render, SAMPLE_TEXT, linearScale, logScale };
})();
