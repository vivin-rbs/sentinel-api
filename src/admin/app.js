"use strict";

const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  // textContent only. Paths and client names come from callers and must never be parsed as HTML.
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function row(cells) {
  const tr = document.createElement("tr");
  for (const cell of cells) tr.appendChild(cell);
  return tr;
}

function td(text, className) {
  return el("td", className, text);
}

function badge(event) {
  const cell = document.createElement("td");
  cell.appendChild(el("span", "badge " + event.replace(/[^a-z_]/g, ""), event));
  return cell;
}

function renderTiles(totals) {
  const tiles = [
    ["Allowed", totals.allow || 0, "var(--allow)"],
    ["Denied", totals.deny || 0, "var(--deny)"],
    ["Unauthorized", totals.unauthorized || 0, "var(--unauth)"],
    ["Rate limited", totals.rate_limited || 0, "var(--limit)"],
  ];
  const box = $("tiles");
  box.replaceChildren();
  for (const [label, value, color] of tiles) {
    const tile = el("div", "tile");
    tile.style.setProperty("--tile", color);
    tile.appendChild(el("div", "label", label));
    tile.appendChild(el("div", "value", value.toLocaleString()));
    box.appendChild(tile);
  }
}

function render(data) {
  renderTiles(data.totals);

  $("clients").replaceChildren(
    ...data.clients.map((c) =>
      row([td(c.name, "mono"), td(c.limit_per_minute, "num"), td(c.allow, "num"), td(c.deny, "num"), td(c.rate_limited, "num"), td(c.bad_path, "num")])
    )
  );

  $("policy").replaceChildren(
    ...data.permissions.map((p) => row([td(p.client, "mono"), td(p.method, "mono"), td(p.path, "mono")]))
  );

  $("events").replaceChildren(
    ...data.recent.map((e) =>
      row([
        td(new Date(e.ts * 1000).toLocaleTimeString(), "mono"),
        badge(e.event),
        td(e.client === null ? "none" : e.client, "mono"),
        td(e.method, "mono"),
        td(e.path, "mono"),
      ])
    )
  );
  $("empty").hidden = data.recent.length > 0;

  const mins = Math.floor(data.uptime_secs / 60);
  $("footer").textContent =
    "Upstream " + data.upstream + "  |  " + data.rate_limit_per_minute + " requests per client per minute  |  up " +
    (mins < 60 ? mins + " min" : Math.floor(mins / 60) + " h " + (mins % 60) + " min");
}

function setStatus(ok, text) {
  $("dot").className = "dot " + (ok ? "ok" : "bad");
  $("status-text").textContent = text;
}

async function refresh() {
  try {
    const response = await fetch("/api/summary", { cache: "no-store", credentials: "same-origin" });
    if (!response.ok) throw new Error("HTTP " + response.status);
    render(await response.json());
    setStatus(true, "Live");
  } catch (error) {
    setStatus(false, "Disconnected");
  }
}

refresh();
setInterval(refresh, 2000);
