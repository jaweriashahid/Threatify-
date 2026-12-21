// History store + Supabase sync rules, against a stand-in cloud that
// behaves like the real table (one account per user id, legacy rows
// with no client_id). Run: npm run test:sync
const path = require("path"), fs = require("fs"), os = require("os");
const root = path.resolve(__dirname, "..");
const fresh = () => { delete require.cache[require.resolve(path.join(root, "app/main/store.js"))]; return require(path.join(root, "app/main/store.js")); };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
let pass = 0, fail = 0;
const check = (ok, name, detail) => { ok ? pass++ : fail++; console.log(ok ? "PASS" : "FAIL", name, ok ? "" : JSON.stringify(detail)); };
const idle = () => new Promise((r) => setTimeout(r, 60));
// Like cloud.js: every call names the account it is for and fails if a
// different one (or nobody) is signed in; a request in flight keeps the
// account it started with (supabase-js sends the token it had then).
function makeCloud() {
  const table = new Map(); let user = "A", signedIn = true;
  const cloud = {
    table, FETCH_LIMIT: 500, delayMs: 0,
    setUser: (u) => { user = u; signedIn = Boolean(u); },
    isSignedIn: () => signedIn, userId: () => (signedIn ? user : ""),
    requireUser(owner) {
      if (!signedIn) throw new Error("Not signed in");
      if (owner && user !== owner) throw new Error("The signed-in account changed during sync");
      return user;
    },
    async push(rs, owner) {
      const as = cloud.requireUser(owner);
      if (cloud.delayMs) await new Promise((r) => setTimeout(r, cloud.delayMs));
      if (rs.some((r) => String(r.title).includes("\u0000") || String(r.title).includes("REFUSED"))) {
        throw Object.assign(new Error("invalid input syntax"), { code: "22P02" });
      }
      rs.forEach((r) => { if (!table.has(r.clientId)) table.set(r.clientId, { ...r, user: as }); });
      return rs.length;
    },
    async fetchAll(limit, owner) {
      const as = cloud.requireUser(owner);
      return [...table.values()].filter((r) => r.user === as).sort((a, b) => new Date(b.detectedAt) - new Date(a.detectedAt)).slice(0, limit).map((r) => ({ ...r, synced: true }));
    },
    async remove(ids, owner) {
      const as = cloud.requireUser(owner);
      if (cloud.delayMs) await new Promise((r) => setTimeout(r, cloud.delayMs));
      for (const id of ids) {
        if (UUID.test(id) || /^cloud-\d+$/.test(id)) { const r = table.get(id); if (r && r.user === as) table.delete(id); }
        else throw Object.assign(new Error(`invalid input syntax for type uuid: "${id}"`), { code: "22P02" });
      }
    },
  };
  return cloud;
}
const rec = (title, extra = {}) => ({ module: "url", source: "manual", title, indicators: [], score: 5, riskLevel: "Medium", ...extra });
(async () => {
  // C2 legacy delete no longer blocks
  { const cloud = makeCloud(), s = fresh(); s.init(fs.mkdtempSync(path.join(os.tmpdir(), "v-")), null, cloud);
    cloud.table.set("cloud-12", { clientId: "cloud-12", user: "A", title: "legacy", detectedAt: "2026-01-01T00:00:00Z", indicators: [] });
    await s.sync(); await idle();
    await s.remove("cloud-12"); await idle();
    s.add(rec("after delete")); await idle(); const st = await s.sync();
    check(!cloud.table.has("cloud-12") && [...cloud.table.values()].some((r) => r.title === "after delete") && !st.error, "C2 legacy delete works and sync continues", st); }
  // C3 delete on another PC reaches this one; C3b older than fetched page kept
  { const cloud = makeCloud(), pc1 = fresh(); pc1.init(fs.mkdtempSync(path.join(os.tmpdir(), "v-")), null, cloud);
    const r = pc1.add(rec("to delete elsewhere")); await idle(); await pc1.sync();
    cloud.table.delete(r.clientId); await pc1.sync();
    check(!pc1.find(r.clientId), "C3 delete elsewhere propagates", null);
    cloud.FETCH_LIMIT = 2;
    const old = pc1.add(rec("old")); old.detectedAt = "2020-01-01T00:00:00Z"; await idle(); await pc1.sync();
    pc1.add(rec("n1")); await idle(); pc1.add(rec("n2")); await idle(); await pc1.sync();
    check(Boolean(pc1.find(old.clientId)), "C3b record older than the fetched page is kept", pc1.list().map((x) => x.title)); }
  // C5 clipboard without consent stays local; with consent uploads
  { const cloud = makeCloud(), s = fresh(); let consent = false; s.init(fs.mkdtempSync(path.join(os.tmpdir(), "v-")), null, cloud);
    s.setLocalOnlyRule((r) => r.source === "clipboard" && !consent);
    s.add(rec("copied secret", { source: "clipboard" })); await idle(); const st = await s.sync();
    check(![...cloud.table.values()].some((r) => r.title === "copied secret") && st.pending === 0, "C5 clipboard text not uploaded without consent", st);
    check(s.list().some((r) => r.title === "copied secret"), "C5 clipboard text still in local history", null);
    consent = true; s.add(rec("copied ok", { source: "clipboard" })); await idle(); await s.sync();
    check([...cloud.table.values()].some((r) => r.title === "copied ok"), "C5 clipboard text uploaded with consent", null); }
  // C9 account switch
  { const cloud = makeCloud(), s = fresh(); s.init(fs.mkdtempSync(path.join(os.tmpdir(), "v-")), null, cloud);
    s.add(rec("A synced")); await idle(); await s.sync();
    s.add(rec("A not yet synced")); // made while A signed in
    cloud.setUser(null); await idle();
    check(!s.list().some((r) => r.title.startsWith("A ")), "C9 A's history hidden after sign-out", s.list().map((r) => r.title));
    s.add(rec("signed-out report")); await idle();
    cloud.setUser("B"); await s.sync();
    const b = [...cloud.table.values()].filter((r) => r.user === "B").map((r) => r.title);
    check(!b.includes("A not yet synced") && !b.includes("A synced"), "C9 nothing of A uploaded to B", b);
    check(b.includes("signed-out report"), "C9 report made while signed out goes to whoever signs in", b);
    check(!s.list().some((r) => r.title.startsWith("A ")), "C9 B does not see A's history", s.list().map((r) => r.title));
    cloud.setUser("A"); await s.sync();
    const a = [...cloud.table.values()].filter((r) => r.user === "A").map((r) => r.title);
    check(a.includes("A not yet synced") && s.list().some((r) => r.title === "A synced"), "C9 A gets everything back on sign-in", a); }
  // C8 delete during an in-flight sync
  { const cloud = makeCloud(), s = fresh(); s.init(fs.mkdtempSync(path.join(os.tmpdir(), "v-")), null, cloud);
    const slowPush = cloud.push; cloud.push = async (rs) => { await new Promise((r) => setTimeout(r, 200)); return slowPush(rs); };
    const r = s.add(rec("deleted while uploading")); await new Promise((x) => setTimeout(x, 20));
    await s.remove(r.clientId); await new Promise((x) => setTimeout(x, 400)); await s.sync();
    check(!cloud.table.has(r.clientId) && !s.find(r.clientId), "C8 delete during upload is not undone", [...cloud.table.keys()]); }
  // corrupt reports.json is kept, not overwritten
  { const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v-")); fs.writeFileSync(path.join(dir, "reports.json"), "{broken");
    const s = fresh(); s.init(dir, null, makeCloud()); s.add(rec("x"));
    check(fs.readdirSync(dir).some((f) => f.startsWith("reports.json.corrupt-")), "corrupt history file is kept", fs.readdirSync(dir)); }
  // old-format pending deletes (plain strings)
  { const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v-")); const cloud = makeCloud();
    const id = "aaaaaaaa-0000-4000-8000-000000000001"; cloud.table.set(id, { clientId: id, user: "A", title: "t", detectedAt: "2026-12-01T00:00:00Z", indicators: [] });
    fs.writeFileSync(path.join(dir, "reports.json"), JSON.stringify({ nextId: 2, records: [], pendingDeletes: [id] }));
    const s = fresh(); s.init(dir, null, cloud); await s.sync();
    check(!cloud.table.has(id), "old-format pending delete still sent", null); }
  // R2-1 sign-out while a sync is running loses nothing
  { const cloud = makeCloud(), s = fresh(); s.init(fs.mkdtempSync(path.join(os.tmpdir(), "v-")), null, cloud);
    const kept = s.add(rec("kept A report")); await idle(); await s.sync();
    await s.remove(kept.clientId); await idle();   // a delete queued
    s.add(rec("new A report")); cloud.delayMs = 150;
    const running = s.sync(); await new Promise((r) => setTimeout(r, 30));
    cloud.setUser(null);                            // signs out mid-sync
    await running; cloud.delayMs = 0;
    cloud.setUser("A"); await s.sync(); await s.sync();
    const titles = [...cloud.table.values()].filter((r) => r.user === "A").map((r) => r.title);
    check(titles.includes("new A report") && s.list().some((r) => r.title === "new A report"), "R2-1 report made before a mid-sync sign-out is not lost", { titles, local: s.list().map((r) => r.title) }); }
  // R2-3 account switch while a sync is running: no crossing
  { const cloud = makeCloud(), s = fresh(); s.init(fs.mkdtempSync(path.join(os.tmpdir(), "v-")), null, cloud);
    s.add(rec("A private report")); cloud.delayMs = 150;
    const running = s.sync(); await new Promise((r) => setTimeout(r, 30));
    cloud.setUser("B"); s.add(rec("B private report"));
    await running; cloud.delayMs = 0; await s.sync();
    const inB = [...cloud.table.values()].filter((r) => r.user === "B").map((r) => r.title);
    const inA = [...cloud.table.values()].filter((r) => r.user === "A").map((r) => r.title);
    check(!inB.includes("A private report") && !inA.includes("B private report"), "R2-3 no report crosses accounts on a mid-sync switch", { inA, inB });
    check(!s.list().some((r) => r.title === "A private report"), "R2-3 B does not see A's report locally", s.list().map((r) => r.title)); }
  // R2-4 one row the database refuses does not block the others
  { const cloud = makeCloud(), s = fresh(); s.init(fs.mkdtempSync(path.join(os.tmpdir(), "v-")), null, cloud);
    s.add(rec("REFUSED row")); s.add(rec("good row 1")); s.add(rec("good row 2")); await idle();
    const st = await s.sync(); s.add(rec("good row 3")); await idle(); const st2 = await s.sync();
    const titles = [...cloud.table.values()].map((r) => r.title);
    check(["good row 1", "good row 2", "good row 3"].every((t) => titles.includes(t)) && !titles.includes("REFUSED row"), "R2-4 good rows upload next to a refused one", { titles, st, st2 });
    check(/refused/.test(st.error) && st2.pending === 0, "R2-4 the refusal is reported and not retried forever", { st, st2 }); }
  // R2-4b NUL and half emoji are cleaned before upload
  { const cloud = makeCloud(), s = fresh(); s.init(fs.mkdtempSync(path.join(os.tmpdir(), "v-")), null, cloud);
    const r = s.add(rec("a\u0000b " + "x".repeat(298) + "\ud83d\ude00tail")); await idle(); await s.sync();
    check(!r.title.includes("\u0000") && !/[\ud800-\udbff](?![\udc00-\udfff])/.test(r.title) && cloud.table.has(r.clientId), "R2-4b NUL and cut emoji cleaned, row uploads", r.title.slice(-6)); }
  // R2-7 consent withdrawn before upload keeps copied text here
  { const cloud = makeCloud(), s = fresh(); let consent = true; s.init(fs.mkdtempSync(path.join(os.tmpdir(), "v-")), null, cloud);
    s.setLocalOnlyRule((r) => r.source === "clipboard" && !consent);
    cloud.setUser(null); s.add(rec("copied: my OTP is 482913", { source: "clipboard" }));
    consent = false; cloud.setUser("A"); await s.sync();
    check(![...cloud.table.values()].some((r) => r.title.startsWith("copied")), "R2-7 consent withdrawn before upload is respected", [...cloud.table.values()].map((r) => r.title)); }
  console.log(`\nStore/sync: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
