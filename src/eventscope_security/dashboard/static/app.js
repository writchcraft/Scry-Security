"use strict";
const $ = (id) => document.getElementById(id);
const state = {
  token: "",
  view: "overview",
  alertsOffset: 0,
  eventsOffset: 0,
  chart: null,
  alert: null,
};
const pageSize = 25;
const theme = (name) =>
  getComputedStyle(document.documentElement).getPropertyValue(`--${name}`).trim();
function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}
function message(text = "", error = false) {
  $("message").textContent = text;
  $("message").dataset.error = String(error);
}
function modeParams() {
  const value = $("data-mode").value;
  return value === "all"
    ? new URLSearchParams()
    : new URLSearchParams({ synthetic: value });
}
function tableParams() {
  const params = modeParams();
  for (const [id, field] of [
    ["os-filter", "operating_system"],
    ["host-filter", "hostname"],
    ["rule-filter", "rule_id"],
  ])
    if ($(id).value) params.set(field, $(id).value);
  for (const [id, field] of [
    ["since-filter", "since"],
    ["until-filter", "until"],
  ])
    if ($(id).value)
      params.set(field, new Date($(id).value + "Z").toISOString());
  return params;
}
async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      Authorization: `Bearer ${state.token}`,
      "Content-Type": "application/json",
      ...options.headers,
    },
  });
  if (response.status === 409 && path.startsWith("/api/cases"))
    throw new Error("Another edit was saved. Copy your note and refresh this case.");
  if (!response.ok) {
    if (response.status === 401) lock();
    throw new Error(
      `Request failed (${response.status}). Check the token, input and server logs.`,
    );
  }
  return response.json();
}
function showWorkspace(open) {
  $("login").hidden = open;
  $("sidebar").hidden = $("workspace").hidden = !open;
  document.body.classList.toggle("locked", !open);
}
function go(view) {
  state.view = view;
  state.eventsOffset = state.alertsOffset = 0;
  for (const button of document.querySelectorAll("nav button")) {
    const active = button.dataset.view === view;
    button.classList.toggle("active", active);
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
}
function lock() {
  state.token = "";
  state.alert = null;
  $("other-view").replaceChildren();
  $("token").value = "";
  showWorkspace(false);
  $("dialog-content").replaceChildren();
  $("investigation").close();
}
function badge(text) {
  return el(
    "span",
    text.replaceAll("_", " "),
    `badge ${text.replaceAll(" ", "_")}`,
  );
}
function date(value) {
  return value.slice(0, 19).replace("T", " ") + "Z";
}
function emptyRow(body, columns, text) {
  const row = el("tr"),
    cell = el("td", text, "empty");
  cell.colSpan = columns;
  row.append(cell);
  body.append(row);
}
function hourLabel(hour) {
  return hour.slice(0, 16).replace("T", " ") + " UTC";
}
function sentence(value) {
  const words = value.replaceAll("_", " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}
const systems = { windows: "Windows", linux: "Linux" };
function duration(seconds) {
  if (seconds % 3600 === 0) return plural(seconds / 3600, "hour");
  return seconds % 60 === 0 ? plural(seconds / 60, "minute") : plural(seconds, "second");
}
function trigger(rule) {
  const within = ` within ${duration(rule.window_seconds)}`;
  if (rule.mode === "distinct") {
    const field = rule.distinct_field.replace(/^(details|context)\./, "");
    return `${rule.threshold} different ${field.replaceAll("_", " ")} values${within}`;
  }
  if (rule.mode === "sequence")
    return `A match after ${rule.threshold} × ${rule.preceding_event_type.replaceAll("_", " ")}${within}`;
  return rule.threshold === 1 ? "Any matching event" : `${rule.threshold} matching events${within}`;
}
// Every clock hour in the 24 hours up to the latest stored sign-in, including quiet ones.
function hourlyWindow(rows) {
  if (!rows.length) return [];
  const counts = new Map(rows.map((row) => [row.hour, row]));
  const last = Date.parse(rows.at(-1).hour);
  return Array.from({ length: 24 }, (_, index) => {
    const hour = new Date(last - (23 - index) * 3600000).toISOString().slice(0, 16) + "Z";
    const row = counts.get(hour) || { count: 0, failures: 0 };
    return { hour, failed: row.failures, succeeded: row.count - row.failures };
  });
}
function activityChart(rows) {
  state.chart?.destroy();
  state.chart = null;
  if (!window.Chart || !rows.length) return;
  const series = (label, key, colour) => ({
    label,
    data: rows.map((row) => row[key]),
    backgroundColor: theme(colour),
    borderColor: theme("surface"),
    borderWidth: { top: 2 },
    borderRadius: 4,
    maxBarThickness: 22,
  });
  const ticks = { color: theme("muted"), font: { size: 12 } };
  state.chart = new Chart($("activity-chart"), {
    type: "bar",
    data: {
      labels: rows.map((row) => row.hour.slice(11, 16)),
      datasets: [
        series("Successful", "succeeded", "chart-success"),
        series("Failed", "failed", "chart-failed"),
      ],
    },
    options: {
      animation: false,
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: "index", intersect: false },
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: { title: (items) => hourLabel(rows[items[0].dataIndex].hour) },
        },
      },
      scales: {
        x: {
          stacked: true,
          ticks: { ...ticks, maxTicksLimit: 8, maxRotation: 0 },
          grid: { display: false },
          border: { color: theme("border") },
        },
        y: {
          stacked: true,
          beginAtZero: true,
          ticks: { ...ticks, precision: 0, maxTicksLimit: 5 },
          grid: { color: theme("line") },
          border: { display: false },
        },
      },
    },
  });
}
function plural(count, word) {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}
async function overview() {
  const [data, recentReports] = await Promise.all([
    api(`/api/summary?${modeParams()}`),
    api(`/api/incidents?${modeParams()}&limit=5`),
  ]);
  const rows = hourlyWindow(data.authentication_timeline);
  const failed = rows.reduce((total, row) => total + row.failed, 0);
  activityChart(rows);
  $("activity-range").textContent = rows.length
    ? `24 hours to ${hourLabel(rows.at(-1).hour)}`
    : "";
  $("activity-finding").textContent = rows.length
    ? `${plural(failed, "failed sign-in")} in this window`
    : "No sign-ins stored for this evidence.";
  $("activity-finding").dataset.alert = String(failed > 0);

  const fresh = data.statuses.new || 0,
    active = data.statuses.investigating || 0;
  $("open-alerts").textContent = fresh + active;
  $("open-note").textContent = `${fresh} new, ${active} under investigation`;
  $("new-alerts").textContent = fresh;
  $("new-alerts").hidden = !fresh;
  const largest = Math.max(1, ...Object.values(data.severity));
  $("severity-bars").replaceChildren(
    ...["critical", "high", "medium", "low"].map((name) => {
      const count = data.severity[name] || 0,
        row = el("div", null, `severity-row ${name}`),
        track = el("span", null, "track"),
        fill = el("span", null, "fill");
      fill.style.width = `${(count / largest) * 100}%`;
      track.append(fill);
      row.append(el("span", name), track, el("strong", count));
      return row;
    }),
  );

  $("metrics").replaceChildren();
  for (const [label, value] of [
    ["Events collected", data.total_events],
    ["Failed sign-ins", data.authentication_failures],
    ["Network findings", data.network_alerts],
    ["Windows hosts seen", data.hosts.windows || 0],
    ["Linux hosts seen", data.hosts.linux || 0],
    ["Incident reports", data.incident_count],
  ]) {
    const item = el("div");
    item.append(el("dt", label), el("dd", value));
    $("metrics").append(item);
  }

  $("top-sources").replaceChildren();
  if (!data.top_sources.length)
    $("top-sources").append(el("p", "No source addresses linked to alerts.", "empty"));
  for (const source of data.top_sources) {
    const row = el("div", null, "source-row");
    row.append(el("code", source.address), el("span", plural(source.count, "alert")));
    $("top-sources").append(row);
  }
  $("recent-incidents").replaceChildren();
  if (!recentReports.length)
    $("recent-incidents").append(
      el("p", "Open an alert and save a snapshot to create a report.", "empty"),
    );
  for (const report of recentReports) {
    const row = el("div", null, "source-row");
    row.append(el("span", report.title), badge(report.status));
    $("recent-incidents").append(row);
  }
}
async function alerts() {
  const params = tableParams();
  params.set("limit", pageSize);
  params.set("offset", state.alertsOffset);
  if ($("severity-filter").value)
    params.set("severity", $("severity-filter").value);
  if ($("status-filter").value) params.set("status", $("status-filter").value);
  const data = await api(`/api/alerts?${params}`),
    body = $("alert-rows");
  body.replaceChildren();
  if (!data.length)
    emptyRow(body, 7, "No alerts match these filters.");
  for (const alert of data) {
    const row = el("tr"),
      name = el("td", alert.name, "strong"),
      host = el("td", alert.hostname);
    name.append(el("small", alert.rule_id, "mono"));
    host.append(el("small", systems[alert.operating_system]));
    const severity = el("td");
    severity.append(badge(alert.severity));
    const status = el("td");
    status.append(badge(alert.status));
    const action = el("td", null, "action"),
      button = el("button", "Investigate");
    button.setAttribute("aria-label", `Investigate ${alert.name} on ${alert.hostname}`);
    button.addEventListener("click", () =>
      investigate(alert.alert_id).catch((e) => message(e.message, true)),
    );
    action.append(button);
    row.append(
      severity,
      name,
      host,
      el("td", date(alert.timestamp), "time"),
      el("td", plural(alert.evidence_count, "event")),
      status,
      action,
    );
    body.append(row);
  }
  $("alerts-prev").disabled = state.alertsOffset === 0;
  $("alerts-next").disabled = data.length < pageSize;
  $("alerts-page").textContent = `Page ${state.alertsOffset / pageSize + 1}`;
}
async function events() {
  const params = tableParams();
  params.set("limit", pageSize);
  params.set("offset", state.eventsOffset);
  if (["windows", "linux"].includes(state.view))
    params.set("operating_system", state.view);
  if (state.view === "authentication") params.set("category", "authentication");
  if (state.view === "network") params.set("category", "network");
  const data = await api(`/api/events?${params}`),
    body = $("event-rows");
  body.replaceChildren();
  if (!data.length) emptyRow(body, 6, "No events match this view.");
  for (const event of data) {
    const row = el("tr"),
      host = el("td", event.hostname);
    host.append(el("small", systems[event.operating_system]));
    const action = el("td", null, "action"),
      button = el("button", "View event");
    button.addEventListener("click", () => {
      $("dialog-title").textContent = "Event evidence";
      $("dialog-content").replaceChildren(
        el("pre", JSON.stringify(event, null, 2)),
      );
      $("investigation").showModal();
    });
    action.append(button);
    row.append(
      el("td", date(event.timestamp), "time"),
      el("td", event.event_type.replaceAll("_", " "), "strong"),
      host,
      el("td", event.username || "Not recorded"),
      el("td", event.source_ip || event.source, "mono"),
      action,
    );
    body.append(row);
  }
  $("events-prev").disabled = state.eventsOffset === 0;
  $("events-next").disabled = data.length < pageSize;
  $("events-page").textContent = `Page ${state.eventsOffset / pageSize + 1}`;
}
async function rules() {
  const data = await api("/api/rules");
  const panel = $("coverage-panel");
  panel.hidden = state.view !== "coverage";
  if (panel.hidden) return renderRules(data);

  const labels = {
    T1110: "Repeated login attempts", T1098: "Account changes",
    "T1548.003": "Sudo activity", "T1059.001": "PowerShell",
    "T1685.005": "Windows log clearing",
  };
  const platform = el("select");
  platform.setAttribute("aria-label", "Filter coverage by operating system");
  for (const os of ["all", "windows", "linux"])
    platform.add(new Option(systems[os] || "All platforms", os));
  const heading = el("div", null, "coverage-heading");
  const counts = el("h2");
  heading.append(counts, platform);
  const tiles = el("div", null, "coverage-tiles");
  const detail = el("h3");
  panel.replaceChildren(heading, tiles, el("p",
    "A mapping shows which behaviour a rule looks for. It does not prove that a live attack would be detected.",
    "muted"), detail);
  function update() {
    const { rows, groups, gaps } = coverageSummary(data, platform.value);
    counts.textContent = groups.size + " techniques, with " + (rows.length - gaps.length) +
      " of " + rows.length + " rules mapped";
    tiles.replaceChildren();
    const buckets = [...groups].sort((a,b) => b[1].length - a[1].length);
    buckets.push(["Unmapped", gaps]);
    for (const [id, list] of buckets) {
      const button = el("button");
      button.append(el("code", id), el("strong", labels[id] || (id === "Unmapped" ? "Review gaps" : id)),
        el("span", list.length + (list.length === 1 ? " rule" : " rules")));
      button.onclick = () => {
        for (const tile of tiles.children) tile.setAttribute("aria-pressed", String(tile === button));
        detail.textContent = labels[id] ? id + ": " + labels[id] : id + " rules";
        renderRules(list);
      };
      tiles.append(button);
    }
    tiles.firstChild.click();
  }
  platform.onchange = update;
  update();
}

function renderRules(data) {
  $("rule-cards").replaceChildren();
  for (const rule of data) {
    const card = el("article", null, "panel rule"),
      heading = el("div", null, "rule-heading"),
      facts = el("dl");
    heading.append(el("h3", rule.name), badge(rule.severity));
    for (const [term, value] of [
      ["Triggers on", trigger(rule)],
      ["Platforms", rule.operating_systems.map((os) => systems[os]).join(", ")],
      ["Needs", sentence(rule.required_sources.join(", "))],
      ["False positives", rule.false_positives],
      ["Investigate", rule.investigation],
    ])
      facts.append(el("dt", term), el("dd", value));
    card.append(heading, el("code", rule.rule_id), el("p", rule.description), facts);
    if (state.view === "coverage")
      card.append(el("p", "Tested with synthetic events. Not confirmed on live logs.", "muted"));
    $("rule-cards").append(card);
  }
}
async function investigate(id) {
  const data = await api(`/api/alerts/${id}`),
    alert = data.alert;
  state.alert = alert;
  $("dialog-title").textContent = alert.name;
  const content = $("dialog-content");
  content.replaceChildren();
  content.append(
    badge(alert.severity),
    el("p", alert.assessment),
    el("p", alert.description),
    el("h3", "Investigation guidance"),
    el("p", alert.investigation),
    el("p", `Possible false positives: ${alert.false_positives}`),
    el("p", `Defensive actions: ${alert.defensive_actions}`),
    el(
      "p",
      `ATT&CK: ${alert.mitre_techniques.join(", ") || "No automatic mapping"}`,
    ),
  );
  const evidence = el("details"),
    summary = el(
      "summary",
      `Supporting evidence (${plural(data.events.length, "event")})`,
    );
  evidence.append(summary, el("pre", JSON.stringify(data.events, null, 2)));
  content.append(evidence);
  if (Object.keys(alert.context || {}).length)
    content.append(
      el("h3", "Detection context"),
      el("pre", JSON.stringify(alert.context, null, 2)),
    );
  if (alert.history.length)
    content.append(
      el("h3", "Status history"),
      el("pre", JSON.stringify(alert.history, null, 2)),
    );
  const form = el("form"),
    select = el("select");
  select.id = "case-status";
  for (const status of ["new", "investigating", "resolved", "false_positive"]) {
    const option = el("option", sentence(status));
    option.value = status;
    option.selected = status === alert.status;
    select.append(option);
  }
  const actor = el("input"),
    note = el("textarea");
  actor.id = "case-actor";
  actor.required = true;
  actor.maxLength = 200;
  note.id = "case-note";
  note.required = true;
  note.maxLength = 4000;
  for (const [text, id, control] of [
    ["New status", select.id, select],
    ["Analyst name (self-reported)", actor.id, actor],
    ["Investigation note", note.id, note],
  ]) {
    const label = el("label", text);
    label.htmlFor = id;
    form.append(label, control);
  }
  const submit = el("button", "Save investigation status", "primary"),
    feedback = el("p");
  submit.type = "submit";
  feedback.setAttribute("role", "status");
  form.append(submit, feedback);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    submit.disabled = true;
    try {
      await api(`/api/alerts/${id}/status`, {
        method: "PATCH",
        body: JSON.stringify({
          status: select.value,
          actor: actor.value,
          note: note.value,
          expected_revision: alert.revision,
        }),
      });
      $("investigation").close();
      await refresh();
      message("Investigation status saved.");
    } catch (error) {
      feedback.textContent = error.message;
    } finally {
      submit.disabled = false;
    }
  });
  content.append(form);
  content.append(incidentForm(alert));
  $("investigation").showModal();
}

function incidentForm(alert) {
  const section = el("section"),
    form = el("form"),
    inputs = {};
  section.append(
    el("h3", "Save an incident snapshot"),
    el(
      "p",
      "Preserve this alert and its evidence with your interpretation. Saved reports can be exported from Incident Reports.",
      "muted",
    ),
  );
  for (const [name, labelText, initial, maxLength] of [
    ["title", "Incident title", alert.name, 200],
    ["summary", "Incident summary", alert.description, 8000],
    ["analyst", "Report analyst", "", 200],
    [
      "analyst_findings",
      "Analyst interpretation",
      "No analyst interpretation recorded.",
      16000,
    ],
  ]) {
    const input = el(
      name === "summary" || name === "analyst_findings" ? "textarea" : "input",
    );
    input.id = `incident-${name}`;
    input.required = true;
    input.maxLength = maxLength;
    input.value = initial;
    const label = el("label", labelText);
    label.htmlFor = input.id;
    inputs[name] = input;
    form.append(label, input);
  }
  const save = el("button", "Save incident snapshot", "primary"),
    feedback = el("p");
  save.type = "submit";
  feedback.setAttribute("role", "status");
  form.append(save, feedback);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    save.disabled = true;
    try {
      const values = Object.fromEntries(
        Object.entries(inputs).map(([name, input]) => [name, input.value]),
      );
      await api("/api/incidents", {
        method: "POST",
        body: JSON.stringify({ alert_ids: [alert.alert_id], ...values }),
      });
      $("investigation").close();
      go("reports");
      await refresh();
      message("Incident snapshot saved.");
    } catch (error) {
      feedback.textContent = error.message;
    } finally {
      save.disabled = false;
    }
  });
  section.append(form);
  return section;
}

async function downloadReport(id, format) {
  const response = await fetch(`/api/incidents/${id}/export?format=${format}`, {
    headers: { Authorization: `Bearer ${state.token}` },
  });
  if (!response.ok) throw new Error(`Export failed (${response.status}).`);
  const url = URL.createObjectURL(await response.blob()),
    link = el("a");
  link.href = url;
  link.download = `eventscope-${id}.${format}`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

const statuses = ["new", "investigating", "resolved", "false_positive", "closed"];

async function cases(selected) {
  const container = $("other-view");
  container.replaceChildren();
  const mode = modeParams().toString();
  const rows = await api("/api/cases?" + mode);
  if (state.view !== "cases" || mode !== modeParams().toString() || !state.token) return;
  const sidebar = el("aside", null, "case-list");
  const detail = el("section", null, "case-detail");
  const grid = el("div", null, "case-grid");
  grid.append(sidebar, detail);
  container.replaceChildren(grid);
  const create = el("button", "New case", "primary");
  sidebar.append(create);
  const links = [];
  function show(record) {
    for (const [link, row] of links)
      link.setAttribute("aria-pressed", String(row === record));
    detail.replaceChildren();
    if (!record) {
      detail.append(el("h2", "Group related alerts"),
        el("p", "Select New case to start an investigation. Keep lab and real evidence separate."));
      return;
    }
    detail.append(badge(record.status), el("h2", record.title),
      el("p", (record.synthetic ? "Synthetic lab" : "Real evidence") + " · " +
        record.alerts.length + " linked alerts · Revision " + record.revision, "muted"));
    for (const alert of record.alerts) {
      const link = el("button", null, "case-alert");
      link.append(badge(alert.severity), el("span", alert.name),
        el("small", alert.host + " · " + alert.rule));
      link.onclick = () => investigate(alert.id).catch(err => message(err.message, true));
      detail.append(link);
    }
    detail.append(el("h3", "Activity"));
    for (const entry of record.history.slice().reverse()) {
      const item = el("div", null, "case-entry");
      item.append(badge(entry.status), el("strong", entry.analyst),
        el("small", date(entry.timestamp)), el("p", entry.note));
      detail.append(item);
    }
    const snapshot = el("button", "Save incident snapshot");
    snapshot.onclick = async () => {
      snapshot.disabled = true;
      const notes = record.history.map(item =>
        date(item.timestamp) + " · " + item.analyst + " · " + item.status + ": " + item.note
      ).join("\n");
      try {
        if (notes.length > 16000) throw new Error("Case history exceeds the 16,000 character report limit.");
        await api("/api/incidents", {method: "POST", body: JSON.stringify({
          title: record.title, alert_ids: record.alerts.map(a => a.id),
          summary: "Case " + record.case_id + " · revision " + record.revision + " · " + record.status,
          analyst: record.history.at(-1).analyst, analyst_findings: notes,
          status: record.status === "closed" ? "resolved" : record.status,
        })});
        snapshot.textContent = "Saved in Incident Reports";
      } catch (err) { message(err.message,true); snapshot.disabled = false; }
    };
    detail.append(snapshot, caseForm(record));
  }
  for (const row of rows) {
    const link = el("button");
    link.append(el("strong", row.title), el("small",
      row.status.replaceAll("_", " ") + " · " + row.alerts.length + " alerts"));
    link.onclick = () => show(row);
    sidebar.append(link);
    links.push([link,row]);
  }
  show(rows.find(row => row.case_id === selected) || rows[0]);
  create.onclick = async () => {
    try {
      const alerts = await api("/api/alerts?" + mode + "&limit=1000");
      show(null);
      detail.append(caseForm(null, alerts));
    } catch (err) { message(err.message,true); }
  };
}

function caseForm(record, alerts) {
  const form = el("form", null, "case-form");
  function field(name, label, type, max) {
    const wrapper = el("label", label);
    const input = el(type);
    input.name = name;
    input.required = true;
    if (max) input.maxLength = max;
    wrapper.append(input);
    form.append(wrapper);
    return input;
  }
  if (record) {
    const status = field("status", "Case status", "select");
    for (const value of statuses) status.add(new Option(sentence(value), value));
    status.value = record.status;
  } else {
    field("title", "Case title", "input", 180);
    const choices = el("fieldset");
    choices.append(el("legend", "Select up to 100 alerts from the latest 1,000"));
    for (const alert of alerts) {
      const option = el("label"), input = el("input");
      input.type = "checkbox";
      input.name = "alert_ids";
      input.value = alert.alert_id;
      option.append(input, (alert.synthetic ? "Lab · " : "Real · ") + alert.name + " · " + alert.hostname + " · " + date(alert.timestamp));
      choices.append(option);
    }
    if (!alerts.length) choices.append(el("p", "No alerts in this evidence mode."));
    form.append(choices);
  }
  field("analyst", "Analyst", "input", 100);
  field("note", "Investigation note", "textarea", 4000);
  const save = el("button", record ? "Save update" : "Create case", "primary");
  form.append(save);
  form.onsubmit = async e => {
    e.preventDefault();
    const data = new FormData(form);
    const body = Object.fromEntries(data);
    if (record) body.revision = record.revision;
    else {
      body.alert_ids = data.getAll("alert_ids");
      if (!body.alert_ids.length || body.alert_ids.length > 100)
        return message("Choose between one and 100 alerts.",true);
    }
    save.disabled = true;
    try {
      const result = await api("/api/cases" + (record ? "/" + record.case_id : ""), {
        method: record ? "PATCH" : "POST", body: JSON.stringify(body),
      });
      if (state.view === "cases") await cases(result.case_id);
    } catch (err) { message(err.message,true); }
    finally { save.disabled = false; }
  };
  return form;
}

async function reports() {
  const records = await api(`/api/incidents?${modeParams()}`),
    container = $("other-view");
  container.replaceChildren();
  if (!records.length)
    container.append(
      el("p", "No incident reports yet. Open an alert and save a snapshot to create one.", "empty"),
    );
  for (const record of records) {
    const card = el("article", null, "panel"),
      controls = el("div", null, "controls");
    card.append(
      el("h3", record.title),
      el(
        "p",
        `${date(record.created_at)} · ${record.affected_hosts.join(", ")} · ${record.status}`,
      ),
      badge(record.synthetic ? "synthetic lab" : "real evidence"),
    );
    const inspect = el("button", "Read snapshot");
    inspect.addEventListener("click", async () => {
      try {
        const report = await api(`/api/incidents/${record.incident_id}`);
        $("dialog-title").textContent = report.title;
        $("dialog-content").replaceChildren(
          el("h3", "Observed evidence"),
          ...report.observed_evidence.map((text) => el("p", text)),
          el("h3", "Analyst interpretation"),
          el("p", report.analyst_findings),
          el("h3", "Complete snapshot"),
          el("pre", JSON.stringify(report, null, 2)),
        );
        $("investigation").showModal();
      } catch (error) {
        message(error.message, true);
      }
    });
    controls.append(inspect);
    for (const format of ["json", "csv", "html"]) {
      const button = el("button", `Export ${format.toUpperCase()}`);
      button.addEventListener("click", () =>
        downloadReport(record.incident_id, format).catch((error) =>
          message(error.message, true),
        ),
      );
      controls.append(button);
    }
    card.append(controls);
    container.append(card);
  }
}

async function integrity() {
  const records = await api(`/api/integrity?${modeParams()}`),
    container = $("other-view");
  container.replaceChildren();
  if (!records.length)
    container.append(
      el(
        "p",
        "No file baselines in this evidence selection. See the file-integrity setup guide.",
        "empty",
      ),
    );
  for (const record of records) {
    const card = el("article", null, "panel");
    card.append(
      el("h3", record.hostname),
      el(
        "p",
        `Approved by ${record.approved_by} · ${date(record.created_at)} · ${record.file_count} baseline files`,
      ),
      el("p", record.approval_note),
      el("pre", Object.keys(record.roots).join("\n")),
    );
    if (record.latest_scan) {
      const scan = record.latest_scan;
      card.append(
        el(
          "p",
          `${date(scan.timestamp)} · ${scan.files_checked} files checked · ${scan.events.length} changes`,
        ),
      );
      if (scan.errors.length)
        card.append(el("p", scan.errors.join(" "), "notice"));
      if (scan.events.length) {
        const detail = el("details");
        detail.append(
          el("summary", "Change evidence"),
          el("pre", JSON.stringify(scan.events, null, 2)),
        );
        card.append(detail);
      }
    } else card.append(el("p", "No comparison has been recorded.", "muted"));
    container.append(card);
  }
}

async function settings() {
  const [records, policy] = await Promise.all([
      api("/api/sources"),
      api("/api/policy"),
    ]),
    container = $("other-view");
  container.replaceChildren(
    el("h2", "Collector health"),
    el(
      "p",
      "The web process does not collect logs. Run the explicit monitoring CLI separately; this view shows its last committed source checks.",
      "muted",
    ),
  );
  const policyCard = el("article", null, "panel");
  policyCard.append(
    el("h3", "Detection policy"),
    el(
      "p",
      `${policy.policy_id} · ${policy.hosts.length} explicitly configured host scopes`,
    ),
    el(
      "p",
      "Host-policy detections stay inactive on unconfigured hosts. Configure expected behaviour with --policy; saved alerts retain the policy hash and review reasons.",
      "muted",
    ),
  );
  container.append(policyCard);
  if (!records.length)
    container.append(
      el(
        "p",
        "No collector checks recorded. Configure sources before starting --monitor or --collect-once.",
        "empty",
      ),
    );
  for (const record of records) {
    const card = el("article", null, "panel");
    card.append(
      el("h3", record.source_id),
      badge(record.stale ? "stale" : record.status),
      el("p", record.message),
      el(
        "p",
        `Last checked ${date(record.last_checked)} · ${record.events} parsed events · ${record.errors} errors · ${record.skipped} skipped`,
      ),
    );
    if (record.stale)
      card.append(
        el(
          "p",
          "The last source check is stale. Verify that the collector process is still running.",
          "notice",
        ),
      );
    container.append(card);
  }
}
const views = {
  overview: ["Overview", "What your stored logs show, and what needs attention."],
  events: ["Events", "Every collected event, with its original record."],
  alerts: ["Alerts", "Activity that matched a detection rule."],
  authentication: ["Sign-ins", "Successful and failed authentication on every host."],
  windows: ["Windows", "Events collected from Windows hosts."],
  linux: ["Linux", "Events collected from Linux hosts."],
  network: ["Network", "Connections and DNS activity."],
  files: [
    "File integrity",
    "Approved baselines and the changes found since. Create and compare baselines from the command line.",
  ],
  cases: ["Cases", "Group related alerts and keep notes as you investigate."],
  reports: ["Incident reports", "Saved snapshots with their evidence and your findings."],
  coverage: ["ATT&CK coverage", "The attacker behaviour each rule looks for. Select a technique to see its rules."],
  rules: ["Detection rules", "What each rule looks for and how to investigate a match."],
  settings: ["Settings", "Collector health and the active detection policy."],
};
const tableViews = ["events", "alerts", "authentication", "windows", "linux", "network"];
async function refresh() {
  message();
  const view = state.view;
  [$("view-title").textContent, $("view-description").textContent] = views[view];
  $("data-mode").hidden = $("data-notice").hidden = ["rules", "coverage"].includes(view);
  $("table-filters").hidden = !tableViews.includes(view);
  $("overview-lower").hidden = view !== "overview";
  $("alert-table-title").textContent = view === "overview" ? "Latest alerts" : "All alerts";
  $("data-notice").textContent =
    $("data-mode").value === "true"
      ? "Synthetic lab data. These alerts describe practice scenarios, not real incidents."
      : $("data-mode").value === "false"
        ? "Real evidence. What you see depends on the logs this account can read."
        : "Lab and real records together. Check each record's label before acting on it.";
  for (const id of ["overview", "alerts", "events", "rules", "other"])
    $(`${id}-view`).hidden = true;
  if (view === "overview") {
    $("overview-view").hidden = false;
    $("alerts-view").hidden = false;
    await Promise.all([overview(), alerts()]);
  } else if (view === "alerts") {
    $("alerts-view").hidden = false;
    await alerts();
  } else if (
    ["events", "authentication", "windows", "linux", "network"].includes(view)
  ) {
    $("events-view").hidden = false;
    await events();
  } else if (["rules", "coverage"].includes(view)) {
    $("rules-view").hidden = false;
    await rules();
  } else if (view === "cases") {
    $("other-view").hidden = false;
    await cases();
  } else if (view === "reports") {
    $("other-view").hidden = false;
    await reports();
  } else if (view === "files") {
    $("other-view").hidden = false;
    await integrity();
  } else if (view === "settings") {
    $("other-view").hidden = false;
    await settings();
  }
}
$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  state.token = $("token").value;
  try {
    await api("/api/summary");
    $("token").value = "";
    $("login-error").textContent = "";
    showWorkspace(true);
    await refresh();
  } catch (error) {
    if ($("workspace").hidden) $("login-error").textContent = error.message;
    else message(error.message, true);
  }
});
$("navigation").addEventListener("click", (e) => {
  const button = e.target.closest("button[data-view]");
  if (!button) return;
  go(button.dataset.view);
  refresh().catch((error) => message(error.message, true));
});
$("review-alerts").addEventListener("click", () => {
  go("alerts");
  refresh().catch((error) => message(error.message, true));
});
$("refresh").addEventListener("click", () =>
  refresh().catch((e) => message(e.message, true)),
);
$("lock").addEventListener("click", lock);
$("close-dialog").addEventListener("click", () => $("investigation").close());
for (const id of ["data-mode", "severity-filter", "status-filter"])
  $(id).addEventListener("change", () => {
    state.eventsOffset = state.alertsOffset = 0;
    refresh().catch((e) => message(e.message, true));
  });
for (const type of ["events", "alerts"])
  for (const direction of ["prev", "next"])
    $(`${type}-${direction}`).addEventListener("click", () => {
      state[`${type}Offset`] += direction === "next" ? pageSize : -pageSize;
      refresh().catch((e) => message(e.message, true));
    });

$("apply-filters").addEventListener("click", () => {
  state.eventsOffset = state.alertsOffset = 0;
  refresh().catch((e) => message(e.message, true));
});
