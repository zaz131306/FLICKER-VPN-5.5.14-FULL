// failover-fast.test.mjs — FLICKER-VPN round 2, worker C: быстрый обход мёртвых нод.
//
// Что было (замерено виртуальными часами bg-harness ДО правок):
//   • probeThroughProxy на чёрной дыре: 18 000 мс (3 цели × 6 c последовательно);
//   • обход 5 мёртвых нод: переключение каждые ~75 c — 60 c общего кулдауна
//     declareSoftDead + ~15 c на цикл подтверждения;
//   • pending-port: прокси вооружался только через 8,5 c после старта, даже
//     когда ack уже подтвердил порт 1080 (reconcileSocksPort молча возвращал
//     false без установки portConfirmed), а без stats от хоста — вообще никогда.
// После правок: проба — 6 c худший случай; вердикт по другой ноде — сразу;
// порт, подтверждённый ack, грации не ждёт.
//
// Запуск: node --test tests/

import test from "node:test";
import assert from "node:assert/strict";
import { loadBackground, connectAndArm, VLESS_SERVER } from "./bg-harness.mjs";

const mkServers = (n) =>
  Array.from({ length: n }, (_, i) => ({
    ...VLESS_SERVER,
    id: `srv-${String.fromCharCode(97 + i)}`,
    name: `Node ${String.fromCharCode(65 + i)}`,
    host: `n${i}.example.test`,
    ping: 40 + i * 10,
  }));

// fetch, который никогда не отвечает, но честно слушает AbortSignal
// (модель TCP-чёрной дыры: мёртвый SOCKS молчит до аборта).
const blackholeFetch = (url, init) =>
  new Promise((_, rej) => {
    const s = init?.signal;
    if (s) {
      if (s.aborted) return rej(new Error("aborted"));
      s.addEventListener("abort", () => rej(new Error("aborted")), { once: true });
    }
  });
const refusedFetch = async () => { throw new Error("NetworkError when connecting to SOCKS proxy"); };
const okFetch = async () => ({ ok: true, status: 200, text: async () => "success\n" });

async function driveUntil(ctx, cond, maxMs, step = 500) {
  const { clock, STATE, api } = ctx;
  const t0 = clock.now;
  let tick = 0;
  while (clock.now - t0 < maxMs) {
    await clock.advance(step);
    await clock.flush();
    if (++tick % 6 === 0 && STATE.status === "connected") {
      api.hostSend({ type: "stats", bytesSent: 1024, bytesReceived: 4096, rtt: 40, dropped: 0 });
      await clock.flush();
    }
    if (cond()) return clock.now - t0;
  }
  return null;
}

const softDeadCount = (STATE) => STATE.journal.filter((j) => j.kind === "soft-dead").length;

test("проба через SOCKS на чёрной дыре: параллельные цели, худший случай ~6 c, а не 18 c", async () => {
  const ctx = await loadBackground({ storage: { servers: mkServers(2) } });
  try {
    await connectAndArm(ctx, { server: mkServers(2)[0] });
    ctx.api.setFetch(blackholeFetch);
    let settled = null;
    const p = ctx.T.probeThroughProxy(1080).then((r) => { settled = r; });
    const dt = await driveUntil(ctx, () => settled !== null, 30_000, 500);
    assert.ok(dt !== null, "проба обязана завершиться");
    assert.equal(settled.ok, false, "чёрная дыра — проба не прошла");
    assert.ok(dt <= 9_000, `параллельная проба должна уложиться в один таймаут 6 c (+шаг часов): ${dt} мс`);
  } finally { await ctx.teardown(); }
});

test("вердикт по второй мёртвой ноде не ждёт 60 c кулдауна первой", async () => {
  // NOTE: soft-dead в журнале троттлится (JOURNAL_THROTTLE_MS 20 c), поэтому
  // считаем не записи журнала, а реальные переключения currentServer.
  const servers = mkServers(3);
  const ctx = await loadBackground({ storage: { servers } });
  try {
    const { host } = await connectAndArm(ctx, { server: servers[0] });
    ctx.api.setFetch(refusedFetch);
    host.alive = false; // каждый diagnose дальше: tunnelAlive=false
    // Цепочка srv-a -> srv-b -> srv-c: переключения идут одним залпом
    // (внутри одного шага виртуальных часов), поэтому промежуточный srv-b
    // на опросе каждые 500 мс можно не застать — меряем время до srv-c.
    // До правки srv-c достигался только через ~97 c (22 c детекция + 75 c:
    // 60 c общего кулдауна + цикл подтверждения); после — ~22 c.
    const toC = await driveUntil(ctx, () => ctx.STATE.currentServer?.id === "srv-c", 120_000, 500);
    assert.ok(toC !== null, "цепочка переключений должна дойти до третьей ноды");
    assert.ok(softDeadCount(ctx.STATE) >= 1, "первый вердикт вынесен");
    assert.ok(toC <= 60_000,
      `вся цепочка из двух мёртвых нод — без 60 c кулдауна между вердиктами: ${toC} мс`);
    const starts = ctx.api.commands("start").map((m) => m.config?.server);
    assert.ok(starts.includes("n1.example.test"), "srv-b тоже пробовали, а не пропустили: " + JSON.stringify(starts));
  } finally { await ctx.teardown(); }
});

test("порт, подтверждённый ack.listen, не ждёт 8 c грации pending-port", async () => {
  const servers = mkServers(2);
  const ctx = await loadBackground({ storage: { servers } });
  try {
    const { api, STATE, T, clock } = ctx;
    api.setResponder((msg) => {
      if (msg?.command === "start") return [{ type: "ack", listen: "127.0.0.1:1080" }, { type: "status", status: "connected" }];
      if (msg?.command === "diagnose") return null; // diagnose молчит — порт знаем только из ack
      return null;
    });
    api.setFetch(okFetch); // контрольный запрос через SOCKS проходит
    api.hostSend({ type: "hello", version: "5.5.4", drivers: ["vless"], caps: ["ack", "autoPort", "liveness", "routeRules", "probeServers"] });
    await clock.flush();
    const t0 = clock.now;
    await T.startTunnel(servers[0]);
    const dt = await driveUntil(ctx, () => STATE.proxyArmed, 30_000, 500);
    assert.ok(dt !== null, "прокси обязан вооружиться");
    assert.ok(dt <= 7_500, `ack подтвердил порт — вооружаемся при подтверждении туннеля (~6 c), а не через 8 c грации: ${dt} мс`);
    assert.equal(STATE.portConfirmed, true, "порт подтверждён");
  } finally { await ctx.teardown(); }
});

test("pending-port без listen вообще: one-shot таймер вооружает по истечении грации даже без stats", async () => {
  const servers = mkServers(2);
  const ctx = await loadBackground({ storage: { servers } });
  try {
    const { api, STATE, T, clock } = ctx;
    api.setResponder((msg) => {
      if (msg?.command === "start") return [{ type: "ack" }, { type: "status", status: "connected" }]; // ack БЕЗ listen
      if (msg?.command === "diagnose") return null;
      return null;
    });
    api.setFetch(okFetch);
    api.hostSend({ type: "hello", version: "5.5.4", drivers: ["vless"], caps: ["ack", "autoPort", "liveness", "routeRules", "probeServers"] });
    await clock.flush();
    await T.startTunnel(servers[0]);
    // stats НЕ шлём вообще: раньше перевооружение зависело от них и могло
    // не случиться никогда; теперь — one-shot таймер на грацию (3 c).
    const dt = await driveUntil(ctx, () => STATE.proxyArmed, 30_000, 500);
    assert.ok(dt !== null, "прокси обязан вооружиться даже без stats от хоста");
    assert.ok(dt <= 12_000, `вооружение по истечении грации 3 c (+цикл подтверждения ~6 c): ${dt} мс`);
  } finally { await ctx.teardown(); }
});

test("немедленное переключение пропускает ноды с двумя обрывами за окно", async () => {
  const servers = mkServers(3);
  const ctx = await loadBackground({ storage: { servers } });
  try {
    const { host } = await connectAndArm(ctx, { server: servers[0] });
    assert.equal(ctx.STATE.currentServer?.id, "srv-a");
    // srv-a и srv-b уже умирали дважды — немедленный путь их не берёт
    ctx.T.noteTunnelDeath("srv-a", "обрыв 1");
    ctx.T.noteTunnelDeath("srv-a", "обрыв 2");
    ctx.T.noteTunnelDeath("srv-b", "обрыв 1");
    ctx.T.noteTunnelDeath("srv-b", "обрыв 2");
    await ctx.T.recoverFromDeadTunnel("тест: текущая нода мертва");
    await driveUntil(ctx, () => ctx.STATE.currentServer?.id === "srv-c", 30_000, 500);
    assert.equal(ctx.STATE.currentServer?.id, "srv-c",
      "переключение идёт на свежую ноду, а не обратно на дважды мёртвую: " + ctx.STATE.currentServer?.id);
  } finally { await ctx.teardown(); }
});
