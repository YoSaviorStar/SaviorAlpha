import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { existsSync, readFileSync } from "node:fs";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const publicFiles = new Map([
  ["/", "index.html"],
  ["/index.html", "index.html"],
  ["/src-logo.png", "src-logo.png"]
]);
if (existsSync(path.join(root, ".env"))) {
  const envText = readFileSync(path.join(root, ".env"), "utf8");
  for (const line of envText.split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (match && process.env[match[1]] === undefined) {
      process.env[match[1]] = match[2].replace(/^(['"])(.*)\1$/, "$2");
    }
  }
}

const port = Number(process.env.PORT || 3000);
const baseUrl = (process.env.PUBLIC_BASE_URL || "http://localhost:3000").replace(/\/$/, "");
const universeId = process.env.ROBLOX_UNIVERSE_ID || "3334323577";
const apiKey = process.env.ROBLOX_OPEN_CLOUD_API_KEY || "";
const clientId = process.env.ROBLOX_OAUTH_CLIENT_ID || "";
const clientSecret = process.env.ROBLOX_OAUTH_CLIENT_SECRET || "";
const sessionSecret = process.env.SESSION_SECRET || "";
const stateFile = path.resolve(root, process.env.SRC_STATE_FILE || "./data/community-state.json");

const POLLS = [
  { id: "season10", title: "What should Ranked Season 10 be?", options: ["Squads", "5v5s", "6v6s"] },
  { id: "placementsX", title: "How many placement matches for Season X?", options: ["10", "5"] }
];
const BOARDS = {
  "9": { store: "RANKED_SEASON9_LB", encoding: "rank-rp-1e9" },
  "8": { store: "RANKED_SEASON8_LB", encoding: "rank-rp-1e9" },
  "7": { store: "RANKED_SEASON7_2_LB", encoding: "rank-rp-1e9" },
  "6": { store: "RANKED_SEASON6_LB", encoding: "raw-rating", scoreLabel: "Stored rating" },
  "5": { store: "RankedSeason5Leaderboard", encoding: "raw-rating", scoreLabel: "Stored score" }
};
const CURRENT_SEASON = "9";
const SESSION_HISTORY = {
  store: "SRC_PLAYER_SESSIONS_S9_HISTORY_V1",
  order: "SRC_PLAYER_SESSIONS_S9_HISTORY_ORDER_V1"
};

const pendingOAuth = new Map();
const cache = new Map();
const avatarCache = new Map();
let writeQueue = Promise.resolve();
let voteState = { votes: {} };

function logError(area, error) {
  console.error("[SRC]", area, error instanceof Error ? error.message : String(error));
}

function sendJson(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(body));
}

function safeEqual(a, b) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

function parseCookies(header = "") {
  const result = {};
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    try {
      result[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1).trim());
    } catch {}
  }
  return result;
}

function requestIsSecure(req) {
  const forwardedProto = String(req.headers["x-forwarded-proto"] || "")
    .split(",")[0].trim().toLowerCase();
  return forwardedProto === "https" || baseUrl.startsWith("https://");
}

function sessionUser(req) {
  if (sessionSecret.length < 32) return null;
  const cookies = parseCookies(req.headers.cookie || "");
  const raw = cookies["__Host-src_session"] || cookies.src_session;
  if (!raw) return null;
  const separator = raw.lastIndexOf(".");
  if (separator <= 0) return null;
  const payload = raw.slice(0, separator);
  const signature = raw.slice(separator + 1);
  const expected = createHmac("sha256", sessionSecret).update(payload).digest("base64url");
  if (!safeEqual(signature, expected)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!Number.isFinite(parsed.expiresAt) || parsed.expiresAt < Date.now() ||
        !parsed.user?.id || parsed.user.eligible !== true) return null;
    return parsed.user;
  } catch {
    return null;
  }
}

function setSession(res, user, req) {
  const expiresAt = Date.now() + 14 * 24 * 60 * 60 * 1000;
  const payload = Buffer.from(JSON.stringify({ user, expiresAt })).toString("base64url");
  const signature = createHmac("sha256", sessionSecret).update(payload).digest("base64url");
  const token = encodeURIComponent(payload + "." + signature);
  const secure = requestIsSecure(req);
  const cookieName = secure ? "__Host-src_session" : "src_session";
  const secureAttribute = secure ? "; Secure" : "";
  const cookie = cookieName + "=" + token +
    "; Path=/; HttpOnly; SameSite=Lax; Max-Age=1209600; Expires=" +
    new Date(expiresAt).toUTCString() + secureAttribute;
  const clearLegacy = secure
    ? "src_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure"
    : null;
  res.setHeader("Set-Cookie", clearLegacy ? [cookie, clearLegacy] : cookie);
}

function clearSession(res, req) {
  const secure = requestIsSecure(req) ? "; Secure" : "";
  res.setHeader("Set-Cookie", [
    "__Host-src_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure",
    "src_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT" + secure
  ]);
}

function withCache(key, ttlMs, load) {
  const existing = cache.get(key);
  if (existing && existing.until > Date.now()) return existing.promise;
  const promise = Promise.resolve().then(load);
  cache.set(key, { promise, until: Date.now() + ttlMs });
  promise.catch(() => cache.delete(key));
  return promise;
}

async function cloudGet(resource, allowMissing = false) {
  if (!apiKey) throw new Error("Open Cloud key is not configured");
  const endpoint = "https://apis.roblox.com/cloud/v2/universes/" +
    encodeURIComponent(universeId) + resource;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    let response;
    try {
      response = await fetch(endpoint, { headers: { "x-api-key": apiKey } });
    } catch (error) {
      if (attempt === 2) throw error;
      await new Promise(resolve => setTimeout(resolve, 250 * (2 ** attempt)));
      continue;
    }
    if (allowMissing && response.status === 404) return null;
    if (response.ok) return response.json();
    if ((response.status === 429 || response.status >= 500) && attempt < 2) {
      const retryAfter = Number(response.headers.get("retry-after"));
      const delayMs = Number.isFinite(retryAfter) && retryAfter > 0
        ? Math.min(retryAfter * 1000, 3000)
        : 250 * (2 ** attempt);
      await response.body?.cancel();
      await new Promise(resolve => setTimeout(resolve, delayMs));
      continue;
    }
    throw new Error("Open Cloud read failed with HTTP " + response.status);
  }
  throw new Error("Open Cloud read failed after retries");
}

function storePath(store, key) {
  return "/data-stores/" + encodeURIComponent(store) +
    "/scopes/global/entries/" + encodeURIComponent(String(key));
}

function decodeStoredValue(value) {
  if (typeof value !== "string") return value ?? null;
  try { return JSON.parse(value); } catch { return value; }
}

async function readStoreValue(store, key) {
  const entry = await cloudGet(storePath(store, key), true);
  return entry ? decodeStoredValue(entry.value) : null;
}

function orderedPath(store, maxPageSize) {
  const query = new URLSearchParams({ maxPageSize: String(maxPageSize), orderBy: "value desc" });
  return "/ordered-data-stores/" + encodeURIComponent(store) +
    "/scopes/global/entries?" + query.toString();
}

async function orderedEntries(store, maxPageSize, allowMissing = false) {
  const response = await cloudGet(orderedPath(store, maxPageSize), allowMissing);
  return response?.orderedDataStoreEntries || [];
}

async function orderedEntry(store, key) {
  const path = "/ordered-data-stores/" + encodeURIComponent(store) +
    "/scopes/global/entries/" + encodeURIComponent(String(key));
  return cloudGet(path, true);
}

function tierName(level) {
  if (level >= 25) return "Apex Predaceous";
  if (level >= 21) return "Austral " + (level - 20);
  if (level >= 17) return "Diamond " + (level - 16);
  if (level >= 13) return "Platinum " + (level - 12);
  if (level >= 9) return "Gold " + (level - 8);
  if (level >= 5) return "Silver " + (level - 4);
  if (level >= 1) return "Bronze " + level;
  return "Unranked";
}

async function usernames(ids) {
  const cleanIds = [...new Set(ids.map(Number).filter(id => Number.isInteger(id) && id > 0))];
  if (!cleanIds.length) return new Map();
  const response = await fetch("https://users.roblox.com/v1/users", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ userIds: cleanIds, excludeBannedUsers: false })
  });
  if (!response.ok) return new Map();
  const body = await response.json();
  return new Map((body.data || []).map(user => [Number(user.id), user]));
}

async function peakFor(id) {
  return withCache("peak:" + id, 60_000, () => readStoreValue("RANKED_SEASON9_PEAKS", id));
}

async function publicPlayerMeta(id) {
  return withCache("public-meta:" + id, 60_000, () => readStoreValue("SRC_PUBLIC_PLAYER_META_V1", id));
}

function safeCounter(value) {
  if (value === null || value === undefined || value === "") return null;
  const number = Number(value);
  return Number.isFinite(number) ? Math.max(0, Math.floor(number)) : null;
}

function profileDataFromStore(record) {
  const rootRecord = record && typeof record === "object" ? record : {};
  const playerData = rootRecord.PlayerData || rootRecord.playerData || rootRecord;
  const savedStats = playerData.Stats || rootRecord.Stats || {};
  const savedRanked = playerData.Ranked || rootRecord.Ranked || {};
  const playerLevel = savedStats.PlayerLevel || savedStats.playerLevel || {};
  const placement = savedRanked.Placement || savedRanked.placement || {};

  return {
    stats: {
      level: safeCounter(playerLevel.Level ?? playerData.Level),
      xp: safeCounter(playerLevel.XP ?? playerData.XP),
      wins: safeCounter(savedStats.Wins ?? playerData.Wins),
      winStreak: safeCounter(savedStats.Winstreak ?? playerData.Winstreak),
      totalKills: safeCounter(savedStats.TotalKills),
      totalAssists: safeCounter(savedStats.TotalAssists),
      totalDamage: safeCounter(savedStats.TotalDamage)
    },
    ranked: {
      rank: safeCounter(savedRanked.Rank),
      rp: safeCounter(savedRanked.RP)
    },
    placement: {
      matches: safeCounter(placement.Matches),
      wins: safeCounter(placement.Wins),
      losses: safeCounter(placement.Losses)
    }
  };
}

async function currentSeasonRank(userId, savedRanked = {}) {
  let rankLevel = safeCounter(savedRanked.rank);
  let rp = safeCounter(savedRanked.rp);
  try {
    const entry = await orderedEntry(BOARDS[CURRENT_SEASON].store, userId);
    const score = Number(entry?.value);
    if (Number.isFinite(score) && score >= 0) {
      rankLevel = Math.floor(score / 1_000_000_000);
      rp = Math.floor(score - rankLevel * 1_000_000_000);
    }
  } catch {}
  return {
    level: rankLevel,
    name: rankLevel > 25 ? "Rank " + rankLevel : tierName(rankLevel ?? 0),
    rp
  };
}

async function addPublicFlags(players) {
  const ids = [...new Set(players.map(player => String(player.userId || ""))
    .filter(id => /^[1-9][0-9]{0,19}$/.test(id)))];
  const metadata = new Map();
  for (let start = 0; start < ids.length; start += 12) {
    const batch = ids.slice(start, start + 12);
    const records = await Promise.all(batch.map(async id => {
      try { return [id, await publicPlayerMeta(id)]; } catch { return [id, null]; }
    }));
    for (const [id, value] of records) metadata.set(id, value);
  }
  for (const player of players) {
    const value = metadata.get(String(player.userId));
    if (value?.showNationality === true && typeof value.flag === "string" && value.flag.length <= 8) {
      player.flag = value.flag;
    } else {
      delete player.flag;
    }
  }
  return players;
}

function boardStatistics(rows, config) {
  const scores = rows.map(row => Number(row.rp ?? row.score)).filter(Number.isFinite);
  const rankCounts = new Map();
  for (const row of rows) {
    if (row.rank) rankCounts.set(row.rank, (rankCounts.get(row.rank) || 0) + 1);
  }
  return {
    entryCount: rows.length,
    scoreLabel: config.encoding === "rank-rp-1e9" ? "RP" : (config.scoreLabel || "Stored score"),
    topScore: scores.length ? Math.max(...scores) : null,
    averageScore: scores.length ? Math.round(scores.reduce((sum, score) => sum + score, 0) / scores.length) : null,
    rankedCount: rankCounts.size ? rows.filter(row => row.rank).length : 0,
    rankDistribution: [...rankCounts.entries()].map(([rank, count]) => ({ rank, count }))
      .sort((a, b) => b.count - a.count)
  };
}

async function loadBoard(season) {
  const config = BOARDS[season];
  if (!config) return { season, rows: [], encoding: "unavailable" };
  const entries = await orderedEntries(config.store, 100);
  const names = await usernames(entries.map(entry => Number(entry.id)));
  const rows = entries.map((entry, index) => {
    const userId = Number(entry.id);
    const score = Number(entry.value) || 0;
    const user = names.get(userId);
    if (config.encoding === "rank-rp-1e9") {
      const rankLevel = Math.floor(score / 1_000_000_000);
      const rp = Math.floor(score - rankLevel * 1_000_000_000);
      return {
        position: index + 1, userId,
        username: user?.name || "User_" + userId,
        displayName: user?.displayName || user?.name || "User_" + userId,
        rankLevel,
        rank: rankLevel > 25 ? "Rank " + rankLevel : tierName(rankLevel),
        rp, score
      };
    }
    return {
      position: index + 1, userId,
      username: user?.name || "User_" + userId,
      displayName: user?.displayName || user?.name || "User_" + userId,
      rankLevel: null, rank: null, rp: null, score, scoreLabel: config.scoreLabel || "Stored score"
    };
  });
  await addPublicFlags(rows);
  if (season === "9") {
    await Promise.all(rows.map(async row => {
      try { row.peak = await peakFor(row.userId); } catch { row.peak = null; }
    }));
  }
  return {
    season, store: config.store, encoding: config.encoding, updatedAt: Date.now(), rows,
    statistics: boardStatistics(rows, config)
  };
}

async function loadLive() {
  const query = new URLSearchParams({ maxPageSize: "100", orderBy: "desc" });
  const response = await cloudGet("/memory-store/sorted-maps/SRC_LIVE_MATCHES_S9/items?" + query);
  const matches = (response.items || [])
    .map(item => decodeStoredValue(item.value))
    .filter(match => match && match.status === "live")
    .sort((a, b) => Number(b.updatedAt || 0) - Number(a.updatedAt || 0));
  await addPublicFlags(matches.flatMap(match => match.players || []));
  return matches;
}

async function loadSessions() {
  const query = new URLSearchParams({ maxPageSize: "100", orderBy: "desc" });
  const [response, historyRows] = await Promise.all([
    cloudGet("/memory-store/sorted-maps/SRC_PLAYER_SESSIONS_S9_V1/items?" + query),
    recentSessionHistory(50)
  ]);
  const cutoff = Math.floor(Date.now() / 1000) - 55;
  const playersById = new Map();
  for (const player of historyRows) {
    playersById.set(String(player.userId), { ...player, status: "offline" });
  }
  for (const item of response.items || []) {
    const player = decodeStoredValue(item.value);
    if (!player || Number(player.userId) <= 0) continue;
    const current = {
      ...player,
      status: Number(player.lastSeenAt || 0) >= cutoff ? "online" : "offline"
    };
    const key = String(current.userId);
    const previous = playersById.get(key);
    if (!previous || current.status === "online" ||
        Number(current.lastSeenAt || 0) >= Number(previous.lastSeenAt || 0)) {
      playersById.set(key, current);
    }
  }
  const players = [...playersById.values()]
    .sort((a, b) => Number(b.status === "online") - Number(a.status === "online") ||
      Number(b.lastSeenAt || 0) - Number(a.lastSeenAt || 0))
    .slice(0, 100);
  await addPublicFlags(players);
  return players;
}

async function loadMatchById(id) {
  const record = await readStoreValue("SRC_MATCH_HISTORY_S9_V1", id);
  if (typeof record === "string") {
    try { return JSON.parse(record); } catch { return null; }
  }
  return record;
}

async function recentSessionHistory(limit = 50) {
  const boundedLimit = Math.max(1, Math.min(Number(limit) || 50, 100));
  return withCache("session-history:list:" + boundedLimit, 30_000, async () => {
    const entries = await orderedEntries(SESSION_HISTORY.order, boundedLimit, true);
    const records = [];
    for (let start = 0; start < entries.length; start += 10) {
      const batch = entries.slice(start, start + 10);
      const values = await Promise.all(batch.map(entry =>
        withCache("session-history:" + entry.id, 60_000, () =>
          readStoreValue(SESSION_HISTORY.store, entry.id))
      ));
      records.push(...values.filter(record => record && Number(record.userId) > 0));
    }
    return records;
  });
}

async function recentCompletedMatches(limit = 100) {
  const boundedLimit = Math.max(1, Math.min(Number(limit) || 100, 100));
  const query = new URLSearchParams({ maxPageSize: String(boundedLimit), orderBy: "desc" });
  const response = await cloudGet(
    "/memory-store/sorted-maps/SRC_LIVE_MATCHES_S9/items?" + query,
    true
  );
  return (response?.items || [])
    .map(item => decodeStoredValue(item.value))
    .filter(match => match && match.status === "completed" &&
      Number(match.season || CURRENT_SEASON) === Number(CURRENT_SEASON));
}

async function recentMatches(limit = 40, userId = null) {
  const boundedLimit = Math.max(1, Math.min(Number(limit) || 40, 100));
  const [entries, fallbackMatches] = await Promise.all([
    orderedEntries("SRC_MATCH_HISTORY_S9_ORDER", boundedLimit),
    recentCompletedMatches(boundedLimit).catch(() => [])
  ]);
  const rows = [];
  for (let start = 0; start < entries.length; start += 8) {
    const batch = entries.slice(start, start + 8);
    const matches = await Promise.all(batch.map(entry => loadMatchById(entry.id)));
    rows.push(...matches.filter(Boolean));
  }
  const byId = new Map();
  for (const match of fallbackMatches) {
    byId.set(String(match.id || match.endedAt || match.startedAt), match);
  }
  for (const match of rows) {
    byId.set(String(match.id || match.endedAt || match.startedAt), match);
  }
  const merged = [...byId.values()]
    .sort((a, b) => Number(b.endedAt || b.startedAt || 0) - Number(a.endedAt || a.startedAt || 0))
    .slice(0, boundedLimit);
  await addPublicFlags(merged.flatMap(match => match.players || []));
  if (userId) {
    const wanted = Number(userId);
    return merged.filter(match => (match.players || []).some(player => Number(player.userId) === wanted));
  }
  return merged;
}
async function loadStats() {
  const [matches, currentBoard] = await Promise.all([
    recentMatches(100),
    withCache("board:" + CURRENT_SEASON, 15_000, () => loadBoard(CURRENT_SEASON))
  ]);
  const runics = new Map();
  const skins = new Map();
  let participantCount = 0;
  const add = (map, name) => {
    if (typeof name === "string" && name.trim() && name !== "None") map.set(name, (map.get(name) || 0) + 1);
  };
  for (const match of matches) {
    for (const player of match.players || []) {
      participantCount += 1;
      add(runics, player.saviorRunic);
      add(runics, player.survivorRunic);
      add(skins, player.saviorSkin);
      add(skins, player.survivorSkin);
    }
  }
  const ranked = map => [...map.entries()]
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);
  return {
    season: CURRENT_SEASON,
    leaderboardStatistics: currentBoard.statistics || null,
    matchCount: matches.length,
    participantCount,
    runics: ranked(runics),
    skins: ranked(skins)
  };
}

async function isEligible(userId) {
  const marker = await readStoreValue("SRC_PLAYER_ELIGIBILITY_V1", userId);
  if (marker !== null && marker !== undefined && marker !== false) return true;
  for (const board of Object.values(BOARDS)) {
    const pathForEntry = "/ordered-data-stores/" + encodeURIComponent(board.store) +
      "/scopes/global/entries/" + encodeURIComponent(String(userId));
    const entry = await cloudGet(pathForEntry, true);
    if (entry && Number(entry.value) > 0) return true;
  }
  return false;
}

async function readBody(req, maxBytes = 8192) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBytes) throw new Error("Request too large");
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  return text ? JSON.parse(text) : {};
}

async function persistVotes(nextState) {
  await mkdir(path.dirname(stateFile), { recursive: true });
  const tempFile = stateFile + ".tmp";
  await writeFile(tempFile, JSON.stringify(nextState), { mode: 0o600 });
  await rename(tempFile, stateFile);
}

async function initVotes() {
  try {
    const saved = JSON.parse(await readFile(stateFile, "utf8"));
    if (saved && typeof saved.votes === "object") voteState = saved;
  } catch {
    voteState = { votes: {} };
  }
}

function countsFor(pollId) {
  const poll = POLLS.find(item => item.id === pollId);
  const votes = voteState.votes[pollId] || {};
  const counts = Object.fromEntries(poll.options.map(option => [option, 0]));
  for (const option of Object.values(votes)) {
    if (Object.hasOwn(counts, option)) counts[option] += 1;
  }
  return { counts, total: Object.values(counts).reduce((sum, count) => sum + count, 0) };
}

function originAllowed(req) {
  return req.headers.origin === baseUrl;
}

function jsonResponseError(res, error, status = 503) {
  logError("request", error);
  sendJson(res, status, { error: "SRC service is not ready. Check the server setup and try again." });
}

async function staticFile(res, pathname) {
  const fileName = publicFiles.get(pathname);
  if (!fileName) {
    res.writeHead(404);
    return res.end();
  }
  const file = path.join(root, fileName);
  const types = {
    ".html": "text/html; charset=utf-8",
    ".png": "image/png",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml"
  };
  try {
    const data = await readFile(file);
    res.writeHead(200, {
      "Content-Type": types[path.extname(file)] || "application/octet-stream",
      "Cache-Control": path.basename(file) === "index.html" ? "no-cache" : "public, max-age=3600"
    });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end("Not found");
  }
}

async function avatarImage(userId) {
  const cached = avatarCache.get(userId);
  if (cached && cached.until > Date.now()) return cached;
  const thumbnailResponse = await fetch("https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=" +
    encodeURIComponent(userId) + "&size=150x150&format=Png&isCircular=false");
  if (!thumbnailResponse.ok) throw new Error("Roblox avatar lookup failed");
  const thumbnail = await thumbnailResponse.json();
  const imageUrl = thumbnail.data?.[0]?.imageUrl;
  if (!imageUrl) throw new Error("No Roblox avatar thumbnail");
  const parsed = new URL(imageUrl);
  if (parsed.protocol !== "https:" || !parsed.hostname.endsWith("rbxcdn.com")) {
    throw new Error("Unexpected avatar image host");
  }
  const imageResponse = await fetch(parsed);
  if (!imageResponse.ok) throw new Error("Roblox avatar image unavailable");
  const value = {
    bytes: Buffer.from(await imageResponse.arrayBuffer()),
    type: imageResponse.headers.get("content-type") || "image/png",
    until: Date.now() + 10 * 60_000
  };
  avatarCache.set(userId, value);
  return value;
}

function securityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; form-action 'self' https://apis.roblox.com; base-uri 'self'; frame-ancestors 'none'");
}

const server = createServer(async (req, res) => {
  securityHeaders(res);
  const url = new URL(req.url || "/", baseUrl);
  const pathname = url.pathname;
  const user = sessionUser(req);

  if (req.method === "GET" && pathname === "/api/health") {
    return sendJson(res, 200, {
      ok: true,
      configured: Boolean(apiKey && universeId),
      oauthConfigured: Boolean(clientId && clientSecret && sessionSecret.length >= 32)
    });
  }
  if (req.method === "GET" && pathname === "/api/me") {
    let flag;
    if (user) {
      try {
        const meta = await publicPlayerMeta(user.id);
        if (meta?.showNationality === true && typeof meta.flag === "string") flag = meta.flag;
      } catch {}
    }
    return sendJson(res, 200, {
      user: user ? { id: user.id, username: user.username, displayName: user.displayName, flag } : null
    });
  }

  if (req.method === "GET" && pathname === "/auth/login") {
    if (!clientId || !clientSecret || sessionSecret.length < 32) {
      return sendJson(res, 503, { error: "Roblox OAuth is not configured on this host yet." });
    }
    const state = randomBytes(32).toString("base64url");
    const verifier = randomBytes(48).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    pendingOAuth.set(state, { verifier, expiresAt: Date.now() + 5 * 60_000 });
    const auth = new URL("https://apis.roblox.com/oauth/v1/authorize");
    auth.search = new URLSearchParams({
      client_id: clientId,
      redirect_uri: baseUrl + "/auth/callback",
      scope: "openid profile",
      response_type: "code",
      state,
      code_challenge: challenge,
      code_challenge_method: "S256"
    }).toString();
    res.writeHead(302, { Location: auth.toString(), "Cache-Control": "no-store" });
    return res.end();
  }

  if (req.method === "GET" && pathname === "/auth/callback") {
    const state = url.searchParams.get("state") || "";
    const pending = pendingOAuth.get(state);
    pendingOAuth.delete(state);
    if (!pending || pending.expiresAt < Date.now() || !url.searchParams.get("code")) {
      res.writeHead(302, { Location: "/?login=failed" });
      return res.end();
    }
    try {
      const form = new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        grant_type: "authorization_code",
        code: url.searchParams.get("code"),
        redirect_uri: baseUrl + "/auth/callback",
        code_verifier: pending.verifier
      });
      const tokenResponse = await fetch("https://apis.roblox.com/oauth/v1/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form
      });
      if (!tokenResponse.ok) throw new Error("Roblox token exchange failed");
      const token = await tokenResponse.json();
      const profileResponse = await fetch("https://apis.roblox.com/oauth/v1/userinfo", {
        headers: { Authorization: "Bearer " + token.access_token }
      });
      if (!profileResponse.ok) throw new Error("Roblox profile lookup failed");
      const profile = await profileResponse.json();
      const id = String(profile.sub || "");
      if (!/^[1-9][0-9]{0,19}$/.test(id)) throw new Error("Roblox returned an invalid account id");
      if (!(await isEligible(id))) {
        res.writeHead(302, { Location: "/?login=not-player" });
        return res.end();
      }
      setSession(res, {
        id,
        username: String(profile.preferred_username || profile.name || "Roblox player").slice(0, 32),
        displayName: String(profile.name || profile.nickname || profile.preferred_username || "Roblox player").slice(0, 32),
        eligible: true
      }, req);
      res.writeHead(302, { Location: "/?login=ok", "Cache-Control": "no-store" });
      return res.end();
    } catch (error) {
      return jsonResponseError(res, error);
    }
  }

  if (req.method === "GET" && pathname === "/auth/logout") {
    clearSession(res, req);
    res.writeHead(302, { Location: "/" });
    return res.end();
  }

  if (req.method === "GET" && pathname === "/api/leaderboard") {
    const season = url.searchParams.get("season") || "9";
    try {
      return sendJson(res, 200, await withCache("board:" + season, 15_000, () => loadBoard(season)));
    } catch (error) {
      return jsonResponseError(res, error);
    }
  }
  if (req.method === "GET" && pathname === "/api/live") {
    try {
      return sendJson(res, 200, { matches: await withCache("live", 3_000, loadLive) });
    } catch (error) {
      return jsonResponseError(res, error);
    }
  }
  if (req.method === "GET" && pathname === "/api/sessions") {
    try {
      return sendJson(res, 200, { players: await withCache("sessions", 8_000, loadSessions) });
    } catch (error) {
      return jsonResponseError(res, error);
    }
  }
  if (req.method === "GET" && pathname === "/api/matches") {
    try {
      const filterUser = url.searchParams.get("userId");
      const limit = Math.max(1, Math.min(Number(url.searchParams.get("limit")) || 40, 100));
      const key = "matches:" + limit + ":" + (filterUser || "all");
      return sendJson(res, 200, { matches: await withCache(key, 12_000, () => recentMatches(limit, filterUser)) });
    } catch (error) {
      return jsonResponseError(res, error);
    }
  }
  if (req.method === "GET" && pathname === "/api/stats") {
    try {
      return sendJson(res, 200, await withCache("stats", 30_000, loadStats));
    } catch (error) {
      return jsonResponseError(res, error);
    }
  }
  if (req.method === "GET" && pathname === "/api/profile/me") {
    if (!user) return sendJson(res, 401, { error: "Connect your Roblox account to view your profile." });
    try {
      const saved = await withCache("profile-data:" + user.id, 30_000, () =>
        readStoreValue("Data", user.id));
      const data = profileDataFromStore(saved);
      const [rank, peak, matches, meta] = await Promise.all([
        currentSeasonRank(user.id, data.ranked),
        peakFor(user.id).catch(() => null),
        withCache("profile-matches:" + user.id, 12_000, () => recentMatches(100, user.id)).catch(() => []),
        publicPlayerMeta(user.id).catch(() => null)
      ]);
      const showNationality = meta?.showNationality === true;
      return sendJson(res, 200, {
        userId: Number(user.id),
        username: user.username,
        displayName: user.displayName,
        season: CURRENT_SEASON,
        nationality: showNationality && typeof meta.nationality === "string"
          ? meta.nationality.slice(0, 64) : null,
        flag: showNationality && typeof meta.flag === "string" && meta.flag.length <= 8
          ? meta.flag : null,
        rank,
        peak,
        stats: data.stats,
        placement: data.placement,
        matches
      });
    } catch (error) {
      return jsonResponseError(res, error);
    }
  }
  if (req.method === "GET" && pathname.startsWith("/api/profile/")) {
    const userId = pathname.slice("/api/profile/".length);
    if (!/^[1-9][0-9]{0,19}$/.test(userId)) return sendJson(res, 400, { error: "Invalid user ID." });
    try {
      const [peak, matches] = await Promise.all([
        peakFor(userId),
        withCache("profile-matches:" + userId, 12_000, () => recentMatches(100, userId))
      ]);
      let flag;
      let nationality;
      try {
        const meta = await publicPlayerMeta(userId);
        if (meta?.showNationality === true) {
          if (typeof meta.flag === "string" && meta.flag.length <= 8) flag = meta.flag;
          if (typeof meta.nationality === "string") nationality = meta.nationality.slice(0, 64);
        }
      } catch {}
      return sendJson(res, 200, { userId: Number(userId), peak, matches, flag, nationality });
    } catch (error) {
      return jsonResponseError(res, error);
    }
  }
  if (req.method === "GET" && pathname === "/api/polls") {
    const polls = POLLS.map(poll => {
      const result = countsFor(poll.id);
      return {
        ...poll,
        counts: result.counts,
        total: result.total,
        myVote: user ? (voteState.votes[poll.id] || {})[user.id] || null : null
      };
    });
    return sendJson(res, 200, { polls, user: user ? { id: user.id, username: user.username } : null });
  }
  if (req.method === "POST" && pathname.startsWith("/api/polls/") && pathname.endsWith("/vote")) {
    if (req.headers.origin !== baseUrl) return sendJson(res, 403, { error: "Request origin was not accepted." });
    if (!user) return sendJson(res, 401, { error: "Connect a Roblox account that has played Savior [Alpha] to vote." });
    const pollId = pathname.slice("/api/polls/".length, -"/vote".length);
    const poll = POLLS.find(item => item.id === pollId);
    if (!poll) return sendJson(res, 404, { error: "Poll not found." });
    try {
      const body = await readBody(req);
      if (!poll.options.includes(body.option)) return sendJson(res, 400, { error: "Choose one of the listed poll options." });
      const result = writeQueue.then(async () => {
        const votes = voteState.votes[pollId] || {};
        if (votes[user.id]) return false;
        const nextState = structuredClone(voteState);
        nextState.votes[pollId] = nextState.votes[pollId] || {};
        nextState.votes[pollId][user.id] = body.option;
        await persistVotes(nextState);
        voteState = nextState;
        return true;
      });
      writeQueue = result.catch(() => {});
      if (!(await result)) return sendJson(res, 409, { error: "This Roblox account has already voted in this poll." });
      const tally = countsFor(pollId);
      return sendJson(res, 200, { ok: true, poll: pollId, counts: tally.counts, total: tally.total, myVote: body.option });
    } catch (error) {
      return jsonResponseError(res, error);
    }
  }
  if (req.method === "GET" && pathname === "/api/bans") {
    const tab = url.searchParams.get("tab") === "unbanned" ? "unbanned" : "banned";
    try {
      const feed = await withCache("moderation", 30_000, () =>
        readStoreValue("SRC_PUBLIC_MODERATION_FEED_V1", "approved"));
      let items = Array.isArray(feed?.items) ? feed.items : [];
      items = items.filter(item => item && item.action === tab);
      await addPublicFlags(items);
      return sendJson(res, 200, { configured: Array.isArray(feed?.items), items });
    } catch (error) {
      if (String(error).includes("HTTP 404")) return sendJson(res, 200, { configured: false, items: [] });
      return jsonResponseError(res, error);
    }
  }
  if (req.method === "GET" && pathname.startsWith("/api/avatar/")) {
    const userId = pathname.slice("/api/avatar/".length);
    if (!/^[1-9][0-9]{0,19}$/.test(userId)) return sendJson(res, 400, { error: "Invalid user ID." });
    try {
      const image = await avatarImage(userId);
      res.writeHead(200, { "Content-Type": image.type, "Cache-Control": "public, max-age=600" });
      return res.end(image.bytes);
    } catch {
      res.writeHead(404, { "Cache-Control": "public, max-age=60" });
      return res.end();
    }
  }

  if (req.method === "GET" || req.method === "HEAD") return staticFile(res, pathname);
  return sendJson(res, 404, { error: "Not found." });
});

await mkdir(path.dirname(stateFile), { recursive: true });
await initVotes();
server.listen(port, () => console.log("SRC Ranked Community listening on port " + port));
