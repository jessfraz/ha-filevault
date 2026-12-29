import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { registerHooks } from "node:module";
import { pathToFileURL } from "node:url";

// Rust serves this locked crate's src/index.js at /app-kit.js.
const metadata = JSON.parse(execFileSync("cargo", ["metadata", "--locked", "--format-version", "1"], {
  cwd: new URL("../", import.meta.url), encoding: "utf8", maxBuffer: 32 * 1024 * 1024,
}));
const kit = metadata.packages.filter(pkg => pkg.name === "ha-app-ui");
assert.equal(kit.length, 1);
const kitUrl = new URL("src/index.js", pathToFileURL(kit[0].manifest_path)).href;
registerHooks({
  resolve(specifier, context, nextResolve) {
    return specifier.split("?", 1)[0] === "./app-kit.js"
      ? { url: kitUrl, format: "module", shortCircuit: true }
      : nextResolve(specifier, context);
  },
});

class Element {
  value = ""; hidden = true; disabled = true; open = false; checked = false;
  textContent = ""; dataset = {}; listeners = new Map();
  children = []; parentElement = null;
  attributes = new Map();
  classes = new Set();
  classList = {
    add: (name) => this.classes.add(name),
    toggle: (name, force) => force ? this.classes.add(name) : this.classes.delete(name),
  };
  setAttribute(name, value) { this.attributes.set(name, String(value)); }
  getAttribute(name) { return this.attributes.get(name) ?? null; }
  removeAttribute(name) { this.attributes.delete(name); }
  async pointerClick(start, end = start) {
    const pointer = { button: 0, isPrimary: true, pointerId: 1 };
    await this.fire("pointerdown", { ...pointer, ...start });
    await this.fire("pointerup", { ...pointer, ...end });
    await this.fire("click", { ...pointer, ...end });
  }
  addEventListener(name, callback) { this.listeners.set(name, callback); }
  removeEventListener(name, callback) { if (this.listeners.get(name) === callback) this.listeners.delete(name); }
  async fire(name, values = {}) {
    const event = {target:this, defaultPrevented:false, preventDefault() {this.defaultPrevented=true;}, ...values};
    await this.listeners.get(name)?.(event);
    return event;
  }
  showModal() { this.open = true; }
  close() { this.open = false; }
  focus() { document.activeElement = this; }
  getBoundingClientRect() { return {left:100,top:100,right:500,bottom:500}; }
  append(...children) { children.forEach(child => this.insertBefore(child,null)); }
  insertBefore(child, before) {
    if (child.parentElement) child.parentElement.children = child.parentElement.children.filter(other => other !== child);
    const index = before ? this.children.indexOf(before) : -1;
    if (index < 0) this.children.push(child); else this.children.splice(index,0,child);
    child.parentElement = this;
  }
  replaceChildren(...children) { this.children.forEach(child => child.parentElement=null); this.children=[]; this.append(...children); }
  contains(child) { return this === child || this.children.some(item=>item.contains(child)); }
}
globalThis.HTMLElement = Element;
const customElements = new Map();
globalThis.customElements = {
  get: name => customElements.get(name),
  define: (name, constructor) => customElements.set(name, constructor),
};
const elements = new Map();
const element = (name) => {
  if (!elements.has(name)) {
    const result = new Element();
    result.id = name;
    elements.set(name, result);
  }
  return elements.get(name);
};
const visibility = new Element();
const windowEvents = new Element();
const realSetTimeout = globalThis.setTimeout;
const realClearTimeout = globalThis.clearTimeout;
const cadenceTimers = new Set();
let clockNow = Date.now();
Date.now = () => clockNow;
globalThis.setTimeout = (callback, delay, ...args) => {
  if (![250, 1_000].includes(delay)) return realSetTimeout(callback, delay, ...args);
  const timer = {delay, callback: () => callback(...args), unref() {}};
  cadenceTimers.add(timer);
  return timer;
};
globalThis.clearTimeout = timer => { if (!cadenceTimers.delete(timer)) realClearTimeout(timer); };
const tick = async delay => {
  const timer = [...cadenceTimers].find(timer => timer.delay === delay);
  assert.ok(timer, `Expected a ${delay} ms UI timer`);
  cadenceTimers.delete(timer);
  await timer.callback();
};
globalThis.document = {hidden: false, documentElement: {dataset: {}}, baseURI: "https://example.invalid/",
  createElement: () => new Element(), querySelector: () => null,
  getElementById: element, addEventListener: visibility.addEventListener.bind(visibility)};
globalThis.location = new URL(document.baseURI);
const entries = [{ url: location.href, state: null }];
globalThis.history = {
  get state() { return entries.at(-1).state; },
  pushState(state, _, url) { location.href = new URL(url, location).href; entries.push({url:location.href,state}); },
  replaceState(state, _, url) { location.href = new URL(url, location).href; entries[entries.length - 1] = {url:location.href,state}; },
  back() { if (entries.length > 1) { entries.pop(); location.href = entries.at(-1).url; void windowEvents.fire("popstate"); } },
};
globalThis.window = { location, history, addEventListener: windowEvents.addEventListener.bind(windowEvents),
  removeEventListener: windowEvents.removeEventListener.bind(windowEvents) };
window.parent = window;
let state = "unknown";
let runtimeCheck = null;
let connection = {host:"mac.example.invalid",port:22,username:"fixture-user",tailscale_host:"100.64.0.2"};
let trust = "trusted";
let failStatus = false;
let initialReportsUnavailable = true;
let holdReports;
let deferred = null;
let attempts = 0;
let sessions = 0;
let trusts = 0;
let checks = 0;
let checkDeferred = null;
let historyRuns = [];
let historyUnavailable = false;
let attemptDeferred = null;
let sessionError = null;
let recoveryReport = {busy:false,retry_after_ms:0,activity:null};
const target = () => ({host: "mac.example.invalid", port: 22, username: "fixture-user",
  host_key_fingerprint: "SHA256:" + "a".repeat(43), trust_status: trust, trusted: trust === "trusted"});
globalThis.fetch = async (path, options) => {
  if (path === "v1/status" || path === "v1/system") {
    if (holdReports) await holdReports;
    if (initialReportsUnavailable) return {ok: false, status: 503};
  }
  if (path === "v1/recovery") {
    assert.equal(options.method,undefined);
    assert.equal(options.body,undefined);
    return {ok:true,json:async()=>recoveryReport};
  }
  if (path.startsWith("v1/connectivity/history") && historyUnavailable) return {ok:false, status:503};
  if (path.startsWith("v1/connectivity/history")) return {ok:true,json:async()=>({connection,results:historyRuns,
    next:null,last_success:{lan:{reachable_at:null,verified_at:null},tailscale:{reachable_at:null,verified_at:null}}})};
  if (path === "v1/connectivity") {
    checks++;
    assert.equal(options.method, "POST");
    assert.equal(options.body, undefined);
    if (checkDeferred) return checkDeferred;
    const lan={dns:"resolved",tcp:"connected",ssh:"identity_needed",error:null};
    const tailscale={dns:"failed",tcp:"not_checked",ssh:"not_checked",error:"dns_failed"};
    const now=Math.floor(Date.now()/1000);
    const run={sequence:checks,started_at:now,finished_at:now,state:"complete",lan,tailscale};
    historyRuns.unshift(run);
    return {ok:true,json:async()=>({lan:{...lan,host:connection.host,port:22},
      tailscale:{...tailscale,host:connection.tailscale_host,port:22},run,nameservers:["192.0.2.53"]})};
  }
  if (path === "v1/system") return {ok: true, json: async () => ({manual_ready: true,
    connection, configuration_errors: [], configuration_notes:["FileVault preboot detection has not been learned."]})};
  if (path === "v1/status") {
    if (failStatus) throw new Error("Synthetic unavailable status");
    return {ok: true, json: async () => ({decision: {state, unlock_available: true},
      runtime_check: runtimeCheck, transport_ready: true, manual_ready: true, connection, configuration_errors: [], configuration_notes:[]})};
  }
  if (path === "v1/session" || path === "v1/manual/session") {
    sessions++;
    if (sessionError) return {ok:false,status:sessionError.status,json:async()=>({error_code:sessionError.code})};
    if (deferred) return deferred;
    return {ok: true, json: async () => ({nonce: "a".repeat(64), expires_in: 60, target: target()})};
  }
  if (path === "v1/manual/trust") {
    trusts++;
    assert.equal(options.headers["X-FileVault-Confirm"], "verified_host_identity");
    assert.equal(options.body, undefined);
    trust = "trusted";
    return {ok: true, json: async () => ({trusted: true})};
  }
  assert.ok(["v1/unlock", "v1/manual/attempt"].includes(path));
  attempts++;
  assert.equal(element("password").value, "");
  assert.equal(new TextDecoder().decode(options.body), "DUMMY_SENTINEL");
  if (path === "v1/manual/attempt") assert.equal(options.headers["X-FileVault-Confirm"], "manual_ssh");
  if (attemptDeferred) return attemptDeferred;
  return {ok: true, json: async () => ({outcome: path === "v1/unlock" ? "booting" : "authenticated"})};
};
await import("../web/app.js");

const checkButton = element("check-connections");
const checkHint = element("check-connections-help");
assert.equal(checkButton.disabled, true);
assert.equal(checkHint.textContent, "Refresh status to load the shared Mac connection.");
let releaseReports;
holdReports = new Promise(resolve => { releaseReports = resolve; });
const retry = element("refresh").fire("click");
assert.equal(checkButton.disabled, true);
assert.equal(checkHint.textContent, "Loading the shared Mac connection…");
initialReportsUnavailable = false;
releaseReports();
await retry;
holdReports = undefined;
assert.equal(checkButton.disabled, false);
assert.equal(checkHint.hidden, true);

failStatus = true;
await element("refresh").fire("click");
assert.match(element("notice").textContent, /^Status unavailable\./);
failStatus = false;
await element("refresh").fire("click");
assert.equal(element("service-status").dataset.kind, "ok");
assert.equal(element("notice").textContent, "");
assert.equal(attempts, 0);
assert.equal(sessions, 0);
const configuredProfile = connection;
for (const emptyProfile of [null, {...configuredProfile, host: ""}]) {
  connection = emptyProfile;
  await element("refresh").fire("click");
  assert.equal(checkButton.disabled, true);
  assert.equal(checkHint.hidden, false);
  assert.equal(checkButton.attributes.get("aria-describedby"), "check-connections-help");
  assert.match(checkHint.textContent, /LAN host.*FileVault app settings/);
  await checkButton.fire("click");
  assert.equal(checks, 0);
}
connection = configuredProfile;
await element("refresh").fire("click");
assert.equal(checkButton.disabled, false);
assert.equal(checkHint.hidden, true);
assert.equal(checkButton.attributes.has("aria-describedby"), false);
const preparedBeforeBookmark = sessions;
location.hash = "/manual-ssh";
await windowEvents.fire("hashchange");
assert.equal(element("recovery").open, true);
assert.equal(element("prepare-recovery").hidden, false);
assert.equal(element("recovery-credentials").hidden, true);
assert.equal(sessions, preparedBeforeBookmark);
assert.equal(element("password").value, "");
await element("cancel-recovery").fire("click");
assert.equal(element("recovery").open, false);
assert.equal(location.hash, "");

assert.equal(element("manual-unlock").parentElement,element("manual-top"));
assert.equal(element("manual-unlock").open,true);
assert.equal(element("connection-checks").open,true);
assert.equal(element("unlock").hidden, true);
assert.equal(element("manual-ssh").hidden, false);
assert.equal(element("shared-target").textContent,"fixture-user@mac.example.invalid:22");
assert.equal(element("shared-runtime").textContent,"100.64.0.2:22");
await element("check-connections").fire("click");
assert.equal(checks,1);
assert.match(element("check-lan").textContent,/identity needs verification/);
assert.match(element("check-tailscale").textContent,/DNS resolution failed/);
assert.match(element("check-resolver").textContent,/192.0.2.53/);
assert.equal(attempts,0);
assert.equal(trusts,0);
assert.equal(element("recovery").open,false);
assert.equal(element("state").textContent,"Unknown");

// Cooldown is a timed limit, not a failed connection, and expires without a click.
sessionError={status:429,code:"cooldown"};
recoveryReport={busy:false,retry_after_ms:62_000,activity:null};
await element("manual-ssh").fire("click");
assert.match(element("notice").textContent,/cooldown is active/);
assert.match(element("recovery-availability").textContent,/1:02 remaining/);
assert.equal(element("manual-ssh").disabled,true);
assert.equal(element("recovery").open,false);
const exactRetry = new Date(clockNow + 62_000).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"});
assert.ok(element("recovery-availability").textContent.includes(exactRetry));
clockNow += 1_000;
await tick(250);
assert.match(element("recovery-availability").textContent,/1:01 remaining/);
clockNow += 61_000;
await tick(250);
assert.match(element("recovery-availability").textContent,/cooldown is over/);
assert.match(element("notice").textContent,/cooldown is over/);
assert.equal(element("manual-ssh").disabled,false);
assert.equal(attempts,0);

element("ssh-activity").open=false;
element("manual-unlock").open=false;
sessionError={status:502,code:"ssh_unavailable"};
recoveryReport={busy:false,retry_after_ms:0,activity:null};
await element("manual-ssh").fire("click");
assert.match(element("notice").textContent,/Could not connect.*SSH server/);
assert.ok(element("notice").classes.has("error"));
await element("refresh").fire("click");
assert.match(element("notice").textContent, /Could not connect.*SSH server/);
assert.equal(element("ssh-activity").open,true);
assert.equal(element("manual-unlock").open,true);
assert.doesNotMatch(element("notice").textContent,/cooldown/);
assert.equal(element("manual-ssh").disabled,false);
sessionError=null;

await element("manual-ssh").fire("click");
assert.equal(element("recovery").open, true);
assert.equal(element("password").disabled, false);
assert.equal(element("submit-recovery").disabled, true);
element("password").value = "DUMMY_SENTINEL";
await element("recovery-form").fire("submit");
assert.equal(attempts, 0);
assert.equal(element("password").value, "");
element("manual-confirm").checked = true;
await element("manual-confirm").fire("change");
element("password").value = "DUMMY_SENTINEL";
await element("recovery-form").fire("submit");
assert.equal(attempts, 1);
assert.equal(element("password").value, "");
assert.equal(element("recovery").open, false);
assert.match(element("notice").textContent, /not confirmed/);
assert.equal(element("ssh-activity").hidden,false);
assert.match(element("activity-summary").textContent,/SSH accepted the password/);
assert.equal(element("state").textContent,"Unknown");
await element("recovery-form").fire("submit");
assert.equal(attempts, 1);

trust = "new";
await element("manual-ssh").fire("click");
assert.equal(element("password").disabled, true);
assert.equal(element("host-trust").hidden, false);
assert.equal(element("trust-host").disabled, true);
assert.equal(trusts, 0);
element("manual-confirm").checked = true;
element("password").value = "DUMMY_SENTINEL";
await element("recovery-form").fire("submit");
assert.equal(attempts, 1);
assert.equal(element("password").value, "");
element("host-confirm").checked = true;
await element("host-confirm").fire("change");
await element("trust-host").fire("click");
assert.equal(trusts, 1);
assert.equal(element("password").disabled, false);
element("password").value = "DUMMY_SENTINEL";
await element("recovery-form").fire("submit");
assert.equal(attempts, 2);

trust = "changed";
await element("manual-ssh").fire("click");
assert.match(element("host-trust-status").textContent, /identity has changed/);
assert.equal(document.activeElement, element("manual-key"));
for (const id of ["confirm-target", "password-field", "submit-recovery"]) assert.equal(element(id).hidden,true);
assert.equal(element("password").disabled, true);
assert.equal(trusts, 1);
element("host-confirm").checked = true;
await element("host-confirm").fire("change");
await element("trust-host").fire("click");
assert.equal(trusts, 2);
for (const id of ["confirm-target", "password-field", "submit-recovery"]) assert.equal(element(id).hidden,false);
assert.equal(document.activeElement, element("manual-confirm"));
assert.equal(element("password").disabled, false);
element("manual-confirm").checked = true;
await element("manual-confirm").fire("change");
element("password").value = "DUMMY_SENTINEL";
await element("recovery-form").fire("submit");
assert.equal(attempts, 3);
assert.equal(element("password").value, "");
assert.equal(element("recovery").open, false);

state = "verified_preboot";
await element("refresh").fire("click");
assert.equal(element("unlock").hidden, false);
await element("unlock").fire("click");
element("password").value = "DUMMY_SENTINEL";
await element("recovery-form").fire("submit");
assert.equal(attempts, 4);
assert.match(element("notice").textContent, /Waiting/);

// Interior clicks and drags never act as backdrop dismissal.
await element("manual-ssh").fire("click");
element("password").value="DUMMY_SENTINEL";
for (const values of [{target:element("recovery-form"),clientX:200,clientY:200},{clientX:200,clientY:200}]) {
  await element("recovery").pointerClick(values);
  assert.equal(element("recovery").open,true);
  assert.equal(element("password").value,"DUMMY_SENTINEL");
}
await element("recovery").pointerClick({clientX:200,clientY:200}, {clientX:10,clientY:10});
assert.equal(element("recovery").open,true);
await element("recovery").pointerClick({clientX:10,clientY:10});
assert.equal(element("recovery").open,false);
assert.equal(element("password").value,"");
assert.equal(document.activeElement,element("manual-ssh"));
assert.equal(attempts,4);
await element("manual-ssh").fire("click");
element("password").value="DUMMY_SENTINEL";
assert.equal((await element("recovery").fire("cancel")).defaultPrevented,true);
assert.equal(element("password").value,"");
assert.equal(element("recovery").open,false);
assert.equal(document.activeElement,element("manual-ssh"));

// Escape and backdrop cannot hide, cancel or duplicate a submitted attempt.
let finishAttempt;
attemptDeferred=new Promise(done=>{finishAttempt=done;});
await element("manual-ssh").fire("click");
element("manual-confirm").checked=true;
element("password").value="DUMMY_SENTINEL";
const submitting=element("recovery-form").fire("submit");
assert.equal(attempts,5);
assert.equal(element("dialog-activity").hidden,false);
assert.equal(element("recovery-credentials").hidden,true);
assert.match(element("recovery-status").textContent,/Waiting for authentication and macOS startup/);
assert.equal(element("recovery-status").dataset.tone,"info");
recoveryReport={busy:true,retry_after_ms:30_000,activity:{active:true,outcome:null,events:[
  {elapsed_ms:0,message:"SSH password authentication started."},
  {elapsed_ms:2_000,message:"SSH accepted the password. Waiting for macOS over Tailscale."},
]}};
await tick(1_000);
assert.equal(element("activity-log").children.length,2);
assert.equal(element("dialog-log").children.length,2);
assert.equal(element("dialog-log").children[1].children[0].textContent,"00:02");
assert.match(element("recovery-status").textContent,/SSH accepted the password.*Waiting/);
assert.doesNotMatch(element("activity-log").children.map(row=>row.children[1].textContent).join(" "),/DUMMY_SENTINEL/);
clockNow += 30_000;
recoveryReport.retry_after_ms=0;
await tick(250);
assert.match(element("recovery-availability").textContent,/cooldown is over.*still running/);
assert.doesNotMatch(element("recovery-availability").textContent,/connect again now/);
assert.equal(element("manual-ssh").disabled,true);
await element("recovery-form").fire("submit");
assert.equal(attempts,5);
await element("recovery").fire("cancel");
await element("recovery").pointerClick({clientX:10,clientY:10});
assert.equal(element("recovery").open,true);
assert.equal(element("password").value,"");
assert.equal(attempts,5);
assert.match(element("recovery-status").textContent,/in progress/);
state="running";
recoveryReport={busy:false,retry_after_ms:15_000,activity:{active:false,outcome:"running",events:[
  ...recoveryReport.activity.events,{elapsed_ms:15_000,message:"macOS responded over Tailscale. The Mac is running."},
]}};
finishAttempt({ok:true,json:async()=>({outcome:"running"})});
await submitting;
attemptDeferred=null;
assert.equal(element("recovery").open,false);
assert.match(element("notice").textContent,/Mac is running/);
assert.equal(element("state").textContent,"Mac is running");
assert.match(element("last-checked").textContent, /^Checked at /);
assert.equal(element("explanation").textContent, "");
assert.equal(element("ssh-activity").hidden,false);
assert.equal(element("activity-log").children.length,3);
assert.equal(element("manual-ssh").disabled,true);
clockNow += 15_000;
await tick(250);
assert.equal(element("manual-ssh").disabled,false);
recoveryReport={...recoveryReport,retry_after_ms:0};

// Running tucks away completed recovery and stale checks, without discarding them.
for (const id of ["ssh-activity", "connection-checks", "manual-unlock"]) {
  assert.equal(element(id).parentElement,element("diagnostics-bottom"));
  assert.equal(element(id).open,false);
}
element("ssh-activity").open=true;
element("manual-unlock").open=true;
await element("refresh").fire("click");
assert.equal(element("ssh-activity").open,true);
assert.equal(element("manual-unlock").open,true);
assert.equal(element("activity-log").children.length,3);

// Current endpoint failures stay visible even with a verified runtime response.
const savedFailure=historyRuns[0];
const freshTime=Math.floor(Date.now()/1000);
historyRuns=[{...savedFailure,started_at:freshTime,finished_at:freshTime}];
await element("refresh").fire("click");
assert.equal(element("state").textContent,"Mac is running");
assert.match(element("last-checked").textContent, /^Checked at /);
assert.equal(element("explanation").textContent, "");
assert.equal(element("connection-checks").parentElement,element("checks-top"));
assert.equal(element("connection-checks").open,true);
assert.equal(element("checks-state").textContent, "Needs attention");
historyRuns=[];
await element("refresh").fire("click");
assert.equal(element("connection-checks").parentElement,element("diagnostics-bottom"));
assert.equal(element("connection-checks").open,false);

// New alerts open the closed checks. Recovery preserves the two tools opened by the user.
for (state of ["unknown", "running", "verified_preboot", "running"]) {
  await element("refresh").fire("click");
  for (const id of ["ssh-activity", "connection-checks", "manual-unlock"]) {
    assert.equal(element(id).open, id !== "connection-checks" || state !== "running", id);
  }
}


// Claim an automatically opened check using its summary before the Mac recovers.
state = "unknown";
await element("refresh").fire("click");
for (const open of [false, true]) {
  await element("connectivity-title").fire("click");
  element("connection-checks").open = open;
}
state = "running";
await element("refresh").fire("click");
assert.equal(element("connection-checks").open, true);
await element("connectivity-title").fire("click");
element("connection-checks").open = false;
await element("ssh-activity-title").fire("click");
element("ssh-activity").open = false;
await element("manual-title").fire("click");
element("manual-unlock").open = false;

// A recovered in-flight trace can disappear after an app restart. Stop polling
// the stale activity and clearly retain an unconfirmed result without retrying.
recoveryReport={busy:true,retry_after_ms:0,activity:{active:true,outcome:null,events:[
  {elapsed_ms:0,message:"Waiting for macOS to finish starting."},
]}};
await element("refresh").fire("click");
assert.equal(element("manual-ssh").disabled,true);
assert.equal(element("ssh-activity").parentElement,element("activity-top"));
assert.equal(element("ssh-activity").open,true);
assert.equal(element("manual-unlock").open,true);
recoveryReport={busy:false,retry_after_ms:0,activity:null};
await tick(1_000);
assert.match(element("activity-summary").textContent,/no longer available.*unconfirmed/);
assert.equal(element("activity-state").textContent,"Unconfirmed");
assert.equal(element("manual-ssh").disabled,false);
assert.equal([...cadenceTimers].some(timer=>timer.delay===1_000),false);
assert.equal(attempts,5);

const good={dns:"resolved",tcp:"connected",ssh:"trusted",error:null};
state="unknown";
const now=Math.floor(Date.now()/1000);
historyRuns=[{sequence:100,started_at:now,finished_at:now,state:"complete",lan:good,tailscale:good}];
await element("refresh").fire("click");
assert.equal(element("connection-checks").parentElement,element("checks-top"));
assert.equal(element("state").textContent,"Unknown");
assert.equal(element("checks-state").textContent, "Passed");
assert.equal(element("connectivity-results").hidden, false);
historyUnavailable = true;
await element("refresh").fire("click");
assert.equal(element("connectivity-results").hidden, true, "A failed refresh must not present old connection checks as current");
assert.match(element("connectivity-status").textContent, /unavailable/i);
assert.equal(element("history-last-success").textContent, "");
assert.equal(element("history-more").hidden, true);
historyUnavailable = false;
await element("refresh").fire("click");
assert.equal(element("connectivity-results").hidden, false);
assert.equal(element("checks-state").textContent, "Passed");
assert.equal(attempts,5);
historyRuns=[{...historyRuns[0],started_at:now-60,finished_at:now-31}];
await element("refresh").fire("click");
assert.equal(element("connection-checks").parentElement,element("checks-top"));
assert.match(element("connectivity-status").textContent,/stale/);
assert.equal(element("checks-state").textContent, "Stale");
assert.equal(element("connectivity-results").dataset.stale,"true");
historyRuns=[{...historyRuns[0],state:"interrupted",finished_at:now}];
await element("refresh").fire("click");
assert.equal(element("connectivity-results").dataset.stale,"true");
historyRuns=[{...historyRuns[0],state:"checking",finished_at:null}];
await element("refresh").fire("click");
assert.equal(element("connectivity-results").dataset.stale,"true");
historyRuns=[];
await element("refresh").fire("click");
assert.equal(element("connection-checks").parentElement,element("checks-top"));
assert.match(element("connectivity-status").textContent,/No saved/);

// Tailscale can remain offline after FileVault unlock while desktop login is
// pending. LAN SSH stays usable without claiming the Mac is locked.
state = "ssh_reachable";
for (runtimeCheck of ["unavailable", "timed_out"]) {
  await element("refresh").fire("click");
  assert.equal(element("state").textContent,"SSH online");
  assert.equal(element("status-card").dataset.state,"ssh_reachable");
  assert.equal(element("unlock").hidden,true);
  assert.equal(element("manual-ssh").hidden,false);
  assert.equal(element("manual-ssh").disabled,false);
  await element("manual-ssh").fire("click");
  assert.equal(element("recovery").open,true);
  await element("cancel-recovery").fire("click");
}
runtimeCheck = null;
assert.equal(attempts,5);

state = "running";
await element("refresh").fire("click");
assert.equal(element("unlock").hidden, true);
assert.equal(element("manual-ssh").hidden, false);
// A new Running observation supersedes the old unconfirmed activity, not its log.
assert.equal(element("ssh-activity").parentElement,element("diagnostics-bottom"));
assert.equal(element("manual-unlock").parentElement,element("diagnostics-bottom"));
assert.equal(element("ssh-activity").open,false);
failStatus = true;
trust = "trusted";
await element("refresh").fire("click");
assert.equal(element("manual-ssh").hidden, false);
assert.equal(element("configuration").hidden, true);
assert.equal(element("connection-checks").parentElement,element("checks-top"));
assert.equal(element("connection-checks").open,true);
assert.equal(element("manual-unlock").open,true);
assert.match(element("setup-note").textContent, /has not been learned/);
await element("manual-ssh").fire("click");
assert.equal(element("recovery").open, true);
await element("cancel-recovery").fire("click");

let resolve;
let finishCheck;
checkDeferred = new Promise(done => {finishCheck = done;});
const checking = element("check-connections").fire("click");
assert.equal(checkButton.attributes.get("aria-busy"), "true");
assert.match(checkHint.textContent, /Checking/);
await element("check-connections").fire("click");
assert.equal(checks,2);
await element("manual-ssh").fire("click");
assert.equal(element("recovery").open,true);
finishCheck({ok:true,json:async()=>({lan:{host:"other.example.invalid"}})});
await checking;
assert.match(element("connectivity-status").textContent,/Stopped waiting/);
assert.match(checkHint.textContent, /Close the .* dialog/);
await element("cancel-recovery").fire("click");
checkDeferred = null;
deferred = new Promise((done) => { resolve = done; });
const opening = element("manual-ssh").fire("click");
document.hidden = true;
await visibility.fire("visibilitychange");
resolve({ok: true, json: async () => ({nonce: "b".repeat(64), expires_in: 60, target: target()})});
await opening;
assert.equal(element("recovery").open, false);
assert.equal(element("password").value, "");
assert.equal(attempts, 5);
console.log("Manual override, separate identity trust, field clearing, status failure and UI race checks passed");
