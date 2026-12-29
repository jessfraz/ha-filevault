import { createAppNavigation, dismissOnBackdrop, isPlainNavigationClick, setActionAvailability, setNotice } from "./app-kit.js?v=__HA_KIT_ASSET_ID__";
import { presentation, connectionChecksPassed, CHECK_FRESHNESS_SECONDS } from "./policy.js?v=__HA_APP_ASSET_ID__";
import { submitOnce } from "./recovery.js?v=__HA_APP_ASSET_ID__";

const byId = (id) => document.getElementById(id);
let noticeSource = null;
function notice(message, error = false, source = "recovery") {
  noticeSource = message ? source : null;
  setNotice(byId("notice"), message, error ? "error" : "status");
}
function showRecoveryStatus(message, tone = "info") {
  const status = byId("recovery-status");
  status.dataset.tone = tone;
  status.textContent = message;
}
const unlock = byId("unlock");
const manual = byId("manual-ssh");
const dialog = byId("recovery");
const password = byId("password");
const confirmation = byId("manual-confirm");
let pending = false;
let refreshing = false;
let canUnlock = false;
let canManual = false;
let nonce = null;
let expiry = null;
let preparation = null;
let mode = null;
let refreshAbort = null;
let epoch = 0;
let macRunning = false;
let recoveryNeedsAttention = false;
let hostTrusted = false;
let sharedConnection;
let checkAbort = null;
let historyAbort = null;
let historyBefore = null;
let lastRun = null;
let freshnessTimer = null;
let dialogOpener = null;
let checkFailed = false;
let recoveryBusy = false;
let retryAt = 0;
let cooldownWasActive = false;
let cooldownEnded = false;
let cooldownTimer = null;
let recoveryTimer = null;
let recoveryAbort = null;
let activity = null;
let activityKey = null;
let localStage = null;

const home = { mode: null };
let recoveryRoute = home;
const navigation = createAppNavigation({
  scope: "filevault",
  parse: (path) => path === "/" ? home : path === "/unlock" ? { mode: "automatic" }
    : path === "/manual-ssh" ? { mode: "manual" } : null,
  format: (route) => route.mode === "manual" ? "/manual-ssh" : route.mode === "automatic" ? "/unlock" : "/",
  fallback: () => home,
  render: renderRecoveryRoute,
  onHostChange: updateHomeLink,
});

function updateHomeLink() {
  const link = document.querySelector(".wordmark");
  if (link) link.href = navigation.url(home);
}

function renderRecoveryRoute(route, opener) {
  const previous = recoveryRoute;
  recoveryRoute = route;
  if (!route.mode) {
    if (previous.mode || dialog.open) clearGrant();
    return;
  }
  if (nonce && mode === route.mode) {
    if (!dialog.open) dialog.showModal();
    return;
  }
  if (mode && mode !== route.mode) clearGrant();
  if (pending || preparation || dialog.open) return;
  dialogOpener = opener ?? (route.mode === "manual" ? manual : unlock);
  byId("recovery-title").textContent = route.mode === "manual" ? "Manual SSH unlock" : "Unlock FileVault";
  byId("attempt-help").textContent = "Start a new connection when you’re ready.";
  showRecoveryStatus("");
  byId("recovery-credentials").hidden = true;
  byId("password-help").hidden = true;
  byId("submit-recovery").hidden = true;
  byId("prepare-recovery").hidden = false;
  dialog.showModal();
  buttons();
  (byId("prepare-recovery").disabled ? byId("cancel-recovery") : byId("prepare-recovery")).focus();
}

function clearRecoveryRoute() {
  clearGrant();
  if (recoveryRoute.mode) navigation.go(home, { replace: true });
}

const outcomeNotices = {
  running: "The Mac is running. Its normal SSH runtime responded after the password attempt.",
  booting: "The password attempt completed. Waiting for the Mac to become available.",
  authenticated: "SSH accepted the password. FileVault unlock and macOS startup are not confirmed. See the SSH diagnostics for the startup check result.",
  unconfirmed: "SSH disconnected before authentication was confirmed. macOS startup is unconfirmed. No retry was made.",
  rejected: "SSH rejected the password attempt. No retry was made.",
  timed_out: "SSH timed out before the password attempt completed. No retry was made.",
  unknown: "The connection to FileVault was interrupted. The submitted attempt may still be running. Check its SSH activity and refresh status before trying again. No retry was made.",
};
const activityLabels = {
  running: "Running", booting: "Waiting for startup", authenticated: "SSH accepted",
  unconfirmed: "Unconfirmed", rejected: "Rejected", timed_out: "Timed out", unknown: "Unconfirmed",
};
const connectionErrors = {
  cooldown: "SSH cooldown is active. No new SSH connection was started and no password was sent.",
  busy: "An SSH operation is already in progress. Follow its activity below; no second attempt was started.",
  ssh_timeout: "The SSH connection timed out. Check the Mac's LAN connection, then connect again. No password was sent.",
  ssh_unavailable: "Could not connect to the Mac's SSH server. Check the Mac's LAN address and SSH service. No password was sent.",
  ssh_identity: "The SSH server identity could not be verified. Check the Mac's connection settings. No password was sent.",
  ssh_resolution: "The Mac's LAN hostname could not be resolved. Check its hostname and local DNS. No password was sent.",
  not_configured: "The Mac connection is not configured. Set its LAN address and username in app settings.",
};
class ConnectionFailure extends Error {}

function coolingDown() { return retryAt > Date.now(); }
function recoveryBlocked() { return recoveryBusy || coolingDown(); }
function renderAvailability() {
  clearTimeout(cooldownTimer);
  const remaining = Math.max(0, Math.ceil((retryAt - Date.now()) / 1000));
  const node = byId("recovery-availability");
  if (!remaining && cooldownWasActive) {
    cooldownWasActive = false;
    cooldownEnded = true;
  }
  const endedMessage = recoveryBusy
    ? "SSH cooldown is over. An SSH operation is still running; wait for it to finish."
    : "SSH cooldown is over. You can connect again now.";
  if (cooldownEnded && (byId("notice").textContent === connectionErrors.cooldown
      || byId("notice").textContent.startsWith("SSH cooldown is over."))) notice(endedMessage);
  if (cooldownEnded && (localStage?.message === connectionErrors.cooldown || localStage?.message?.startsWith("SSH cooldown is over."))) {
    localStage = {message: endedMessage};
    renderActivity();
  }
  node.hidden = !remaining && !recoveryBusy && !cooldownEnded;
  if (remaining) {
    cooldownWasActive = true;
    cooldownEnded = false;
    const minutes = Math.floor(remaining / 60);
    const seconds = String(remaining % 60).padStart(2, "0");
    const until = new Date(retryAt).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", second: "2-digit"});
    node.textContent = recoveryBusy
      ? `SSH cooldown: ${minutes}:${seconds} remaining. Cooldown ends at ${until}; SSH is still running.`
      : `SSH cooldown: ${minutes}:${seconds} remaining. You can connect again at ${until}.`;
    cooldownTimer = setTimeout(() => { renderAvailability(); buttons(); }, 250);
    cooldownTimer.unref?.();
  } else if (recoveryBusy) {
    node.textContent = cooldownEnded ? endedMessage : "An SSH operation is in progress. Its connection and startup checks are shown below.";
  } else node.textContent = cooldownEnded ? endedMessage : "";
}
function renderActivity() {
  const active = pending || !!preparation || activity?.active === true;
  const summary = localStage?.message || (activity?.active
    ? activity.events.at(-1)?.message || "SSH operation in progress…"
    : outcomeNotices[activity?.outcome] || activity?.events.at(-1)?.message || "");
  byId("ssh-activity").hidden = !summary;
  byId("ssh-activity").ariaBusy = String(active);
  const outcome = localStage ? localStage.outcome : activity?.outcome;
  byId("activity-state").textContent = active ? "In progress" : activityLabels[outcome] ?? "Check details";
  byId("activity-summary").textContent = summary;
  placeDiagnostics();
  byId("dialog-activity").hidden = !pending;
  if (pending) showRecoveryStatus(summary);
  const events = activity?.events ?? [];
  const key = JSON.stringify(events);
  if (key === activityKey) return;
  activityKey = key;
  for (const id of ["activity-log", "dialog-log"]) {
    const rows = events.map(event => {
      const row = document.createElement("li");
      const time = document.createElement("time");
      const seconds = Math.floor(event.elapsed_ms / 1000);
      time.textContent = `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
      const message = document.createElement("span");
      message.textContent = event.message;
      row.append(time, message);
      return row;
    });
    byId(id).replaceChildren(...rows);
  }
}
function scheduleRecovery() {
  clearTimeout(recoveryTimer);
  if (!document.hidden && (pending || preparation || activity?.active || recoveryBusy)) {
    recoveryTimer = setTimeout(loadRecovery, 1_000);
    recoveryTimer.unref?.();
  }
}
async function loadRecovery() {
  if (document.hidden || recoveryAbort) return;
  const abort = new AbortController();
  recoveryAbort = abort;
  const timer = setTimeout(() => abort.abort(), 10_000);
  try {
    const response = await fetch("v1/recovery", {cache: "no-store", credentials: "same-origin", signal: abort.signal});
    if (!response.ok) throw new Error("Recovery activity unavailable");
    const report = await response.json();
    if (abort.signal.aborted || recoveryAbort !== abort || document.hidden) return;
    if (typeof report.busy !== "boolean" || !Number.isSafeInteger(report.retry_after_ms)
        || report.retry_after_ms < 0) throw new Error("Invalid recovery status");
    const next = report.activity;
    if (next !== null && (!next || typeof next.active !== "boolean" || !Array.isArray(next.events)
        || next.events.length > 128 || !next.events.every(event => Number.isSafeInteger(event.elapsed_ms)
          && event.elapsed_ms >= 0 && typeof event.message === "string" && event.message.length <= 512)
        || (next.outcome !== null && !Object.hasOwn(outcomeNotices, next.outcome)))) throw new Error("Invalid activity");
    recoveryBusy = report.busy;
    retryAt = Date.now() + report.retry_after_ms;
    const completed = activity?.active === true && next && !next.active && next.outcome;
    if (next === null && activity?.active && !report.busy) {
      activity = {...activity, active:false, outcome:"unconfirmed"};
      localStage = {outcome: "unconfirmed", message: "SSH activity is no longer available. FileVault may have restarted. The previous attempt's result is unconfirmed; no retry was made."};
      notice(localStage.message, true);
      await refresh();
    } else if (next) {
      if (next.active && !activity?.active) {
        openForAttention(byId("ssh-activity"));
        openForAttention(byId("manual-unlock"));
      }
      activity = next;
      if (next.active) localStage = null;
    }
    if (completed && !pending && !preparation) {
      localStage = null;
      notice(outcomeNotices[next.outcome], ["rejected", "timed_out", "unconfirmed", "unknown"].includes(next.outcome));
      await refresh();
    }
    renderAvailability();
    renderActivity();
    buttons();
  } catch {
    if (!abort.signal.aborted && (pending || preparation || activity?.active)) {
      const message = "Waiting for SSH activity from FileVault. The operation may still be running; no retry will be made.";
      byId("activity-summary").textContent = message;
      if (pending) showRecoveryStatus(message, "warning");
    }
  } finally {
    clearTimeout(timer);
    if (recoveryAbort === abort) recoveryAbort = null;
    scheduleRecovery();
  }
}
async function connectionFailure(response) {
  let code = null;
  try { code = (await response.json())?.error_code; } catch { /* Use the HTTP status when no typed body is available. */ }
  if (!Object.hasOwn(connectionErrors, code)) {
    code = {429: "cooldown", 409: "busy", 504: "ssh_timeout", 502: "ssh_unavailable"}[response.status];
  }
  return new ConnectionFailure(connectionErrors[code] || "SSH preparation failed. Connect again to check the target. No password was sent.");
}

function sameConnection(a, b) {
  return a && b && a.host === b.host && a.port === b.port && a.tailscale_host === b.tailscale_host;
}
// A summary activation gives the user ownership of its open state, including
// when a later alert moves the card to the top of the page.
const automaticallyOpened = new WeakSet();
function openForAttention(card) {
  if (!card.open) {
    card.open = true;
    automaticallyOpened.add(card);
  }
}
function diagnosticDisclosure(id, summaryId, top) {
  const card = byId(id);
  const summary = byId(summaryId);
  if (card.open) automaticallyOpened.add(card);
  summary.addEventListener("click", () => automaticallyOpened.delete(card));
  return discreet => {
    if (card.dataset.discreet === String(discreet)) return;
    const parent = byId(discreet ? "diagnostics-bottom" : top);
    const focused = document.activeElement;
    const restore = focused && card.contains(focused);
    if (card.parentElement !== parent) {
      const order = ["connection-checks", "manual-unlock", "ssh-activity"];
      const next = discreet && order.slice(order.indexOf(id) + 1)
        .map(byId).find(other => other.parentElement === parent);
      parent.insertBefore(card, next || null);
    }
    if (discreet && automaticallyOpened.delete(card)) {
      card.open = false;
    } else if (!discreet) {
      openForAttention(card);
    }
    card.dataset.discreet = String(discreet);
    if (restore) (card.open ? focused : summary).focus({preventScroll: true});
  };
}
const placeActivity = diagnosticDisclosure("ssh-activity", "ssh-activity-title", "activity-top");
const placeManual = diagnosticDisclosure("manual-unlock", "manual-title", "manual-top");
const placeConnection = diagnosticDisclosure("connection-checks", "connectivity-title", "checks-top");
function placeDiagnostics() {
  const recoveryAttention = pending || !!preparation || dialog.open || recoveryBusy
    || activity?.active === true || recoveryNeedsAttention;
  placeActivity(macRunning && !recoveryAttention);
  placeManual(macRunning && !recoveryAttention);
  placeChecks();
}
function placeChecks() {
  clearTimeout(freshnessTimer);
  const passed = !checkAbort && !checkFailed && connectionChecksPassed(lastRun, sharedConnection);
  const age = lastRun?.finished_at ? Date.now() / 1000 - lastRun.finished_at : null;
  const freshFailure = !checkAbort && age !== null && age >= 0 && age < CHECK_FRESHNESS_SECONDS && !passed;
  placeConnection(macRunning && !checkFailed && !freshFailure);
  byId("connection-checks").dataset.checks = passed ? "passed" : "attention";
  const stale = lastRun !== null && (lastRun.state !== "complete" || age === null || age >= CHECK_FRESHNESS_SECONDS || age < 0);
  byId("checks-state").textContent = checkAbort ? "Checking…" : checkFailed || freshFailure ? "Needs attention"
    : passed ? "Passed" : stale ? "Stale" : "Unverified";
  byId("checks-state").hidden = macRunning && !checkAbort && !checkFailed && !lastRun;
  byId("connectivity-results").dataset.stale = String(stale);
  byId("connectivity-status").dataset.stale = String(stale);
  if (!checkFailed && age !== null) {
    if (age >= CHECK_FRESHNESS_SECONDS || age < 0) {
      byId("connectivity-status").textContent = `Saved check from ${dateLabel(lastRun.finished_at)} is stale. Check again for current connection results. Saved results do not establish Running.`;
    } else {
      freshnessTimer = setTimeout(placeChecks, (CHECK_FRESHNESS_SECONDS - age) * 1000 + 10);
      freshnessTimer.unref?.();
    }
  }
}
function dateLabel(seconds) {
  return Number.isSafeInteger(seconds) && seconds > 0 ? new Date(seconds * 1000).toLocaleString() : "never";
}
function historyRunValid(run) {
  return Number.isSafeInteger(run?.sequence) && run.sequence > 0
    && Number.isSafeInteger(run.started_at) && run.started_at > 0
    && (run.finished_at === null || (Number.isSafeInteger(run.finished_at) && run.finished_at >= run.started_at))
    && ["checking", "complete", "interrupted"].includes(run.state);
}
async function loadHistory(append = false, directRun = null) {
  if (!sharedConnection || document.hidden || (append && !historyBefore)) return;
  historyAbort?.abort();
  const abort = new AbortController();
  historyAbort = abort;
  const target = {...sharedConnection};
  const timer = setTimeout(() => abort.abort(), 10_000);
  byId("history-more").disabled = true;
  try {
    const response = await fetch(`v1/connectivity/history${append ? `?before=${historyBefore}` : ""}`, {
      cache: "no-store", credentials: "same-origin", signal: abort.signal,
    });
    if (!response.ok) throw new Error("History unavailable");
    const page = await response.json();
    if (historyAbort !== abort || abort.signal.aborted || !sameConnection(target, sharedConnection)) return;
    if (!sameConnection(target, page.connection) || !Array.isArray(page.results)
        || (page.latest != null && !historyRunValid(page.latest))
        || page.results.length > 100 || !page.results.every(historyRunValid)) throw new Error("Invalid history");
    const rows = page.results.map(run => {
      const row = document.createElement("li");
      row.className = "kit-ledger-row";
      const title = document.createElement("strong");
      const suffix = run.state === "checking" ? " · Checking" : run.state === "interrupted" ? " · Interrupted by app restart" : "";
      title.textContent = dateLabel(run.started_at) + suffix;
      row.append(title);
      for (const [key, label, host] of [["lan", "LAN", target.host], ["tailscale", "Tailscale", target.tailscale_host]]) {
        const description = document.createElement("p");
        description.textContent = `${label}: ${endpointResult({...run[key], host, port: target.port}, host, target.port)}`;
        row.append(description);
      }
      return row;
    });
    if (!append) {
      byId("history-list").replaceChildren();
      lastRun = page.latest ?? page.results[0] ?? null;
      if (lastRun) {
        byId("check-lan").textContent = endpointResult({...lastRun.lan,host:target.host,port:target.port},target.host,target.port);
        byId("check-tailscale").textContent = endpointResult({...lastRun.tailscale,host:target.tailscale_host,port:target.port},target.tailscale_host,target.port);
        byId("connectivity-results").hidden = false;
      } else byId("connectivity-results").hidden = true;
      if (!checkFailed) {
        if (lastRun) byId("connectivity-status").textContent = `Last checked ${dateLabel(lastRun.finished_at ?? lastRun.started_at)}. ${page.stale ? "Stale or incomplete; current connection unknown. " : ""}Saved connection results do not establish the Mac's current boot phase.`;
        else byId("connectivity-status").textContent = "No saved connection check for these settings. Background checks start automatically.";
      }
      const success = page.last_success;
      byId("history-last-success").textContent = ["lan", "tailscale"].map(key => {
        const result = success?.[key];
        const label = key === "lan" ? "LAN" : "Tailscale";
        if (!result?.reachable_at && !result?.verified_at) return `${label}: No saved success.`;
        return `${label}: Last reached ${dateLabel(result?.reachable_at)}. Last verified ${dateLabel(result?.verified_at)}.`;
      }).join("\n");
    }
    byId("history-list").append(...rows);
    historyBefore = Number.isSafeInteger(page.next) && page.next > 0 ? page.next : null;
    byId("history-more").hidden = !historyBefore;
    byId("history-status").textContent = `Only checks for these settings are shown. New checks expire after ${page.retention_days ?? 14} days. Older legacy records are retained. No passwords or raw diagnostic messages are saved.`;
    placeChecks();
  } catch {
    if (historyAbort === abort) {
      byId("history-status").textContent = "Saved history unavailable. Check again explicitly; recovery remains available when configured.";
      if (!append) {
        historyBefore = null;
        byId("history-list").replaceChildren();
        byId("history-last-success").textContent = "";
        byId("history-more").hidden = true;
        // Keep a result just obtained by Check connections, not evidence
        // inherited from a prior refresh that we could no longer read.
        if (!directRun || lastRun !== directRun) {
          lastRun = null;
          byId("connectivity-results").hidden = true;
          byId("check-resolver").hidden = true;
          if (!checkFailed) byId("connectivity-status").textContent = "Saved connection checks unavailable. Check again for current results.";
        }
        placeChecks();
      }
    }
  } finally {
    clearTimeout(timer);
    if (historyAbort === abort) historyAbort = null;
    byId("history-more").disabled = false;
  }
}

function cancelChecks() {
  if (checkAbort) {
    checkFailed = true;
    byId("connectivity-status").textContent = "Stopped waiting for the connection check. An accepted check can finish and save its result. No login was attempted.";
  }
  checkAbort?.abort();
  checkAbort = null;
  placeChecks();
}

function configuration(report) {
  const errors = Array.isArray(report?.configuration_errors)
    ? report.configuration_errors.filter((value) => typeof value === "string") : [];
  byId("configuration").textContent = errors.join(" ");
  byId("configuration").hidden = !errors.length;
  const notes = Array.isArray(report?.configuration_notes)
    ? report.configuration_notes.filter((value) => typeof value === "string") : [];
  byId("setup-note").textContent = notes.join(" ");
  byId("setup-note").hidden = !notes.length;
  const target = report?.connection;
  if (target === null || target?.host === "") {
    cancelChecks();
    sharedConnection = null;
    historyAbort?.abort();
    historyBefore = null;
    lastRun = null;
    byId("shared-target").textContent = "Not configured";
    byId("shared-runtime").textContent = target?.tailscale_host
      ? `${target.tailscale_host}:${target.port}` : "Optional, not configured";
    byId("connectivity-status").textContent = "No connection check yet.";
    byId("history-list").replaceChildren();
    byId("history-last-success").textContent = "";
    byId("history-more").hidden = true;
    byId("history-status").textContent = "Configure the Mac connection to see matching history.";
    byId("connectivity-results").hidden = true;
    byId("check-resolver").hidden = true;
    checkFailed = false;
    placeChecks();
    return;
  }
  if (target && typeof target.host === "string" && typeof target.username === "string"
      && Number.isInteger(target.port) && typeof target.tailscale_host === "string") {
    if (sharedConnection && (target.host !== sharedConnection.host
        || target.tailscale_host !== sharedConnection.tailscale_host || target.port !== sharedConnection.port)) {
      cancelChecks();
      byId("connectivity-results").hidden = true;
      byId("check-resolver").hidden = true;
      byId("connectivity-status").textContent = "Connection settings changed. Check again.";
      historyAbort?.abort();
      historyBefore = null;
      lastRun = null;
      checkFailed = false;
      byId("history-list").replaceChildren();
      byId("history-last-success").textContent = "";
      byId("history-more").hidden = true;
    }
    sharedConnection = target;
    byId("shared-target").textContent = target.host
      ? `${target.username || "Set username"}@${target.host}:${target.port}` : "Not configured";
    byId("shared-runtime").textContent = target.tailscale_host
      ? `${target.tailscale_host}:${target.port}` : "Optional, not configured";
    placeChecks();
  }
}

function connectionCheckReason() {
  if (checkAbort) return "Checking the Mac’s connections…";
  if (pending || preparation) return "Wait for the current SSH operation to finish.";
  if (dialog.open) return "Close the SSH dialog to check the connection.";
  if (sharedConnection === undefined) return refreshing
    ? "Loading the shared Mac connection…" : "Refresh status to load the shared Mac connection.";
  if (!sharedConnection) return "Set the Mac’s LAN host in FileVault app settings.";
  return null;
}

function buttons() {
  unlock.hidden = !canUnlock;
  unlock.disabled = !canUnlock || pending || !!preparation || recoveryBlocked();
  byId("manual-availability").textContent = canManual
    ? "Confirm the Mac and its server identity before sending one password login over the LAN."
    : "Set the Mac’s LAN address and username in FileVault settings to use manual SSH.";
  manual.hidden = !canManual;
  manual.disabled = !canManual || pending || !!preparation || recoveryBlocked();
  manual.textContent = preparation ? "Connecting…" : "Connect with SSH";
  const check = byId("check-connections");
  setActionAvailability(check, byId("check-connections-help"), connectionCheckReason());
  check.setAttribute("aria-busy", String(!!checkAbort));
  byId("prepare-recovery").disabled = pending || !!preparation || recoveryBlocked() || (recoveryRoute.mode === "manual" ? !canManual : !canUnlock);
  byId("cancel-recovery").disabled = pending;
  byId("refresh").disabled = pending || !!preparation;
}

function endpointResult(result, host, port) {
  if (!result || result.host !== host || result.port !== port) throw new Error("Connection changed");
  const dns = {not_checked: "DNS not checked", not_configured: "Not configured", resolved: "DNS resolved", failed: "DNS resolution failed",
    timed_out: "DNS timed out", rejected: "Address is invalid or outside the Tailscale network"};
  const tcp = {not_checked: "TCP not checked", connected: "TCP connected", unreachable: "TCP port unreachable", timed_out: "TCP timed out"};
  const ssh = {not_checked: "SSH not checked", trusted: "SSH identity recognized", identity_needed: "SSH reached; server identity needs verification",
    unavailable: "SSH identity could not be checked", timed_out: "SSH handshake timed out"};
  if (!Object.hasOwn(dns, result.dns) || !Object.hasOwn(tcp, result.tcp) || !Object.hasOwn(ssh, result.ssh)) throw new Error("Invalid check");
  if (result.dns !== "resolved") return dns[result.dns];
  if (result.tcp !== "connected") return `${dns[result.dns]}; ${tcp[result.tcp]}`;
  return `${dns[result.dns]}; ${tcp[result.tcp]}; ${ssh[result.ssh]}`;
}

async function checkConnections() {
  if (connectionCheckReason() || document.hidden) return;
  const target = {...sharedConnection};
  const abort = new AbortController();
  checkAbort = abort;
  checkFailed = false;
  lastRun = null;
  placeChecks();
  buttons();
  byId("connectivity-results").hidden = true;
  byId("check-resolver").hidden = true;
  byId("connectivity-status").textContent = "";
  const timer = setTimeout(() => abort.abort(), 12_000);
  try {
    const response = await fetch("v1/connectivity", {method: "POST", cache: "no-store", credentials: "same-origin", signal: abort.signal});
    if (!response.ok) throw new Error("Check unavailable");
    const report = await response.json();
    if (checkAbort !== abort || document.hidden) return;
    if (abort.signal.aborted) throw new Error("Check timed out");
    const lan = endpointResult(report.lan, target.host, target.port);
    const tailscale = endpointResult(report.tailscale, target.tailscale_host, target.port);
    byId("check-lan").textContent = lan;
    byId("check-tailscale").textContent = tailscale;
    byId("connectivity-results").hidden = false;
    if (historyRunValid(report.run)) lastRun = report.run;
    byId("connectivity-status").textContent = `Checked ${new Date().toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"})}. No login was attempted. These results do not establish the Mac's boot phase.`;
    const resolvers = Array.isArray(report.nameservers) ? report.nameservers : [];
    if (resolvers.length && resolvers.length <= 3 && resolvers.every(value => typeof value === "string" && value.length <= 64)) {
      byId("check-resolver").textContent = `FileVault DNS servers: ${resolvers.join(", ")}`;
      byId("check-resolver").hidden = false;
    }
  } catch {
    if (checkAbort === abort) {
      checkFailed = true;
      openForAttention(byId("connection-checks"));
      byId("connectivity-status").textContent = "Connection check unavailable. An accepted check may still finish and save its result. No login was attempted. Check again explicitly.";
    }
  } finally {
    clearTimeout(timer);
    if (checkAbort === abort) checkAbort = null;
    buttons();
    placeChecks();
    await loadHistory(false, lastRun);
  }
}
function clearGrant() {
  const wasOpen = dialog.open;
  const wasPreparing = !!preparation;
  const opener = dialogOpener;
  preparation?.abort();
  preparation = null;
  nonce = null;
  mode = null;
  password.value = "";
  confirmation.checked = false;
  byId("host-confirm").checked = false;
  hostTrusted = false;
  password.disabled = false;
  byId("recovery-credentials").hidden = false;
  showPasswordStep(true);
  byId("prepare-recovery").hidden = true;
  clearTimeout(expiry);
  if (dialog.open) dialog.close();
  if (wasPreparing && !pending) { localStage = null; renderActivity(); }
  buttons();
  if (wasOpen) {
    dialogOpener = null;
    if (!document.hidden && opener) {
      ((!opener.hidden && !opener.disabled) ? opener : byId("refresh")).focus();
    }
  }
  placeDiagnostics();
}
function render(report) {
  const view = presentation(report);
  const running = view.statusState === "running";
  byId("state").textContent = running ? "Mac is running" : view.label;
  byId("explanation").textContent = running ? "" : view.explanation;
  byId("status-card").dataset.state = view.statusState;
  byId("status-card").dataset.tone = view.statusState === "running" ? "success"
    : ["verified_preboot", "ssh_reachable"].includes(view.statusState) ? "info"
    : view.statusState === "unreachable" ? "warning" : "neutral";
  macRunning = running;
  if (macRunning) recoveryNeedsAttention = false;
  placeDiagnostics();
  canUnlock = view.canUnlock;
  if (typeof report?.manual_ready === "boolean") canManual = report.manual_ready;
  if (report) configuration(report);
  if ((mode === "automatic" && !canUnlock) || (mode === "manual" && !canManual)) clearRecoveryRoute();
  buttons();
  if (report?.version) byId("app-version").textContent = report.version;
  byId("transport").textContent = running && report?.runtime_check === "verified"
    ? view.explanation
    : sharedConnection?.tailscale_host
      ? "Automatic checks use Tailscale without a login password. A failed check doesn’t prove the Mac is locked."
      : "Add the Mac’s Tailscale address in FileVault settings for automatic running checks. No login password is needed.";
}
async function refresh() {
  if (pending || refreshing || preparation) return;
  refreshing = true;
  byId("refresh").setAttribute("aria-busy", "true");
  buttons();
  const current = ++epoch;
  const abort = new AbortController();
  refreshAbort = abort;
  const timer = setTimeout(() => abort.abort(), 25_000);
  const options = {cache: "no-store", credentials: "same-origin", signal: abort.signal};
  const capabilities = (async () => {
    try {
      const response = await fetch("v1/system", options);
      if (!response.ok) return;
      const report = await response.json();
      if (current !== epoch || abort.signal.aborted) return;
      if (typeof report.manual_ready === "boolean") canManual = report.manual_ready;
      configuration(report);
      buttons();
    } catch { /* Existing capability remains usable; the server is authoritative. */ }
  })();
  try {
    const response = await fetch("v1/status", options);
    if (!response.ok) throw new Error("Status unavailable");
    const report = await response.json();
    if (current !== epoch || abort.signal.aborted) return;
    render(report);
    byId("service-status").textContent = "Status service connected";
    byId("service-status").dataset.kind = "ok";
    if (noticeSource === "status") notice("");
    byId("last-checked").textContent = `Checked at ${new Date().toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"})}`;
  } catch {
    if (current !== epoch) return;
    render(null);
    byId("service-status").textContent = "Status service unavailable";
    byId("service-status").dataset.kind = "error";
    byId("last-checked").textContent = "No recent observation";
    if (!noticeSource) notice("Status unavailable. Manual SSH remains available when configured.", true, "status");
  } finally {
    await capabilities;
    clearTimeout(timer);
    if (refreshAbort === abort) refreshAbort = null;
    refreshing = false;
    byId("refresh").removeAttribute("aria-busy");
    buttons();
    await loadHistory();
  }
}
function showPasswordStep(ready) {
  byId("confirm-target").hidden = !ready;
  byId("password-field").hidden = !ready;
  byId("submit-recovery").hidden = !ready;
}
async function prepare(selectedMode) {
  const allowed = selectedMode === "manual" ? canManual : canUnlock;
  if (!allowed || pending || preparation || recoveryBlocked() || document.hidden) return;
  if (checkAbort) {
    cancelChecks();
    byId("connectivity-status").textContent = "Stopped waiting for the connection check. An accepted check can finish and save its result. No login was attempted.";
  }
  refreshAbort?.abort();
  epoch++;
  clearGrant();
  dialogOpener = selectedMode === "manual" ? manual : unlock;
  const abort = new AbortController();
  preparation = abort;
  recoveryNeedsAttention = true;
  openForAttention(byId("ssh-activity"));
  openForAttention(byId("manual-unlock"));
  mode = selectedMode;
  cooldownEnded = false;
  renderAvailability();
  activity = null;
  localStage = {message: "Connecting to the Mac's SSH server… No password has been sent."};
  notice("");
  renderActivity();
  buttons();
  scheduleRecovery();
  const timer = setTimeout(() => abort.abort(), 25_000);
  try {
    const response = await fetch(selectedMode === "manual" ? "v1/manual/session" : "v1/session", {
      method: "POST", cache: "no-store", credentials: "same-origin", signal: abort.signal,
    });
    if (!response.ok) throw await connectionFailure(response);
    const grant = await response.json();
    if (abort.signal.aborted || preparation !== abort || document.hidden) return;
    if (!/^[0-9a-f]{64}$/.test(grant?.nonce) || grant?.expires_in !== 60) throw new Error("Invalid grant");
    if (selectedMode === "manual") {
      const target = grant.target;
      if (typeof target?.host !== "string" || target.host.length > 253
          || typeof target.username !== "string" || target.username.length > 255
          || !Number.isInteger(target.port) || target.port < 1 || target.port > 65535
          || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(target.host_key_fingerprint)) throw new Error("Invalid target");
      if (sharedConnection && (target.host !== sharedConnection.host
          || target.port !== sharedConnection.port || target.username !== sharedConnection.username)) {
        throw new Error("Connection changed; refresh status");
      }
      byId("manual-target").textContent = `${target.username}@${target.host}:${target.port}`;
      byId("manual-key").textContent = target.host_key_fingerprint;
      if (!["new", "trusted", "changed"].includes(target.trust_status)
          || target.trusted !== (target.trust_status === "trusted")) throw new Error("Invalid identity status");
      hostTrusted = target.trusted;
      byId("host-trust").hidden = hostTrusted;
      byId("trust-host").disabled = true;
      byId("trust-host").textContent = target.trust_status === "changed"
        ? "Trust verified new identity" : "Trust this SSH server";
      byId("host-trust-status").textContent = target.trust_status === "changed"
        ? "The server identity has changed. Verify the fingerprint independently before trusting this identity. No password has been sent."
        : hostTrusted ? "Recognized SSH server."
          : "First connection to this server. Verify the fingerprint before trusting it. No password has been sent.";
      password.disabled = !hostTrusted;
      showPasswordStep(hostTrusted);
    }
    nonce = grant.nonce;
    expiry = setTimeout(clearRecoveryRoute, 60_000);
    byId("manual-details").hidden = selectedMode !== "manual";
    byId("recovery-title").textContent = selectedMode === "manual" ? "Manual SSH unlock" : "Unlock FileVault";
    byId("attempt-help").textContent = selectedMode === "manual"
      ? "One login attempt. No automatic retries."
      : "Enter the password for this attempt. The field clears as soon as you submit.";
    byId("password-help").hidden = selectedMode !== "manual";
    byId("submit-recovery").textContent = selectedMode === "manual" ? "Send one SSH attempt" : "Unlock";
    byId("submit-recovery").disabled = selectedMode === "manual";
    showRecoveryStatus("");
    navigation.go({ mode: selectedMode }, { opener: dialogOpener });
    byId("recovery-body").scrollTop = 0;
    if (selectedMode === "manual") (hostTrusted ? confirmation : byId("manual-key")).focus();
    else password.focus();
  } catch (error) {
    if (preparation === abort) {
      const timedOut = abort.signal.aborted;
      clearRecoveryRoute();
      const message = timedOut
        ? "The SSH connection timed out. No password was sent. Check the Mac's LAN connection and try again."
        : error instanceof ConnectionFailure ? error.message
          : "The SSH connection could not be prepared. Check the Mac's LAN address and try again. No password was sent.";
      localStage = {message, outcome: timedOut ? "timed_out" : undefined};
      notice(message, true);
      renderActivity();
      await loadRecovery();
    }
  } finally {
    clearTimeout(timer);
    if (preparation === abort) preparation = null;
    if (nonce) localStage = null;
    renderActivity();
    scheduleRecovery();
    buttons();
  }
}
byId("refresh").addEventListener("click", () => Promise.allSettled([loadRecovery(), refresh()]));
byId("check-connections").addEventListener("click", checkConnections);
byId("history-more").addEventListener("click", () => loadHistory(true));
unlock.addEventListener("click", () => prepare("automatic"));
manual.addEventListener("click", () => prepare("manual"));
byId("prepare-recovery").addEventListener("click", () => { if (recoveryRoute.mode) return prepare(recoveryRoute.mode); });
confirmation.addEventListener("change", () => {
  byId("submit-recovery").disabled = pending || recoveryBlocked() || (mode === "manual" && (!confirmation.checked || !hostTrusted));
});
byId("host-confirm").addEventListener("change", () => {
  byId("trust-host").disabled = !byId("host-confirm").checked || pending;
});
byId("trust-host").addEventListener("click", async () => {
  if (mode !== "manual" || !nonce || hostTrusted || pending || !byId("host-confirm").checked) return;
  const grant = nonce;
  pending = true;
  buttons();
  byId("trust-host").disabled = true;
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), 25_000);
  try {
    const response = await fetch("v1/manual/trust", {
      method: "POST", cache: "no-store", credentials: "same-origin", signal: abort.signal,
      headers: {"X-FileVault-Nonce": grant, "X-FileVault-Confirm": "verified_host_identity"},
    });
    if (!response.ok || (await response.json()).trusted !== true) throw new Error("Unconfirmed");
    if (nonce !== grant || mode !== "manual" || document.hidden) return;
    hostTrusted = true;
    byId("host-trust").hidden = true;
    byId("host-trust-status").textContent = "Server identity remembered. Enter a password for one attempt, or cancel to use automatic checks without a password.";
    password.disabled = false;
    showPasswordStep(true);
    byId("submit-recovery").disabled = !confirmation.checked;
    (confirmation.checked ? password : confirmation).focus();
  } catch {
    clearRecoveryRoute();
    notice("Server identity confirmation did not complete. Connect again explicitly; no password was sent.", true);
  } finally {
    clearTimeout(timer);
    pending = false;
    buttons();
  }
});
byId("recovery-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!nonce || pending || !mode) { password.value = ""; return; }
  if (recoveryBlocked()) {
    clearRecoveryRoute();
    notice(connectionErrors[recoveryBusy ? "busy" : "cooldown"], true);
    return;
  }
  if (mode === "manual" && (!confirmation.checked || !hostTrusted)) {
    password.value = "";
    showRecoveryStatus("Confirm this target before sending a password.", "warning");
    return;
  }
  if ((mode === "automatic" && !canUnlock) || (mode === "manual" && !canManual)) { clearRecoveryRoute(); return; }
  pending = true;
  const grant = nonce;
  const selectedMode = mode;
  nonce = null;
  clearTimeout(expiry);
  epoch++;
  canUnlock = false;
  buttons();
  byId("submit-recovery").disabled = true;
  password.disabled = true;
  confirmation.disabled = true;
  byId("recovery-credentials").hidden = true;
  byId("recovery-title").textContent = "Unlocking Mac…";
  byId("attempt-help").textContent = "Waiting for SSH to finish and the Mac to come online. No second password attempt will be sent.";
  byId("submit-recovery").textContent = "Waiting for SSH…";
  localStage = {message: "Sending one SSH password attempt. Waiting for authentication and macOS startup…"};
  renderActivity();
  scheduleRecovery();
  const outcome = await submitOnce(password, grant, fetch, selectedMode);
  pending = false;
  clearRecoveryRoute();
  confirmation.disabled = false;
  localStage = {outcome, message: outcomeNotices[outcome] || connectionErrors[outcome]};
  notice(localStage.message, Object.hasOwn(connectionErrors, outcome) || ["rejected", "timed_out", "unconfirmed", "unknown"].includes(outcome));
  renderActivity();
  await Promise.allSettled([loadRecovery(), refresh()]);
});
function dismissRecovery() {
  password.value = "";
  if (pending) {
    showRecoveryStatus("The submitted operation is in progress. Wait for its result; no retry will be made.");
    return;
  }
  recoveryNeedsAttention = false;
  clearGrant();
  if (recoveryRoute.mode) navigation.backTo(home);
}
byId("cancel-recovery").addEventListener("click", dismissRecovery);
dialog.addEventListener("cancel", event => { event.preventDefault(); dismissRecovery(); });
dismissOnBackdrop(dialog, dismissRecovery);
function suspend() {
  cancelChecks(); historyAbort?.abort(); refreshAbort?.abort(); recoveryAbort?.abort();
  clearTimeout(recoveryTimer);
  clearTimeout(cooldownTimer);
  epoch++;
  clearGrant();
}
window.addEventListener("pagehide", suspend);
document.addEventListener("visibilitychange", async () => {
  if (document.hidden) suspend();
  else { navigation.restore(); renderAvailability(); await Promise.allSettled([loadRecovery(), refresh()]); }
});
updateHomeLink();
document.querySelector(".wordmark")?.addEventListener("click", (event) => {
  if (!isPlainNavigationClick(event)) return;
  event.preventDefault();
  navigation.go(home);
});
navigation.start();
await Promise.allSettled([loadRecovery(), refresh()]);
