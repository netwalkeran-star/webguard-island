// WebGuard Island v1.1 - Background Service Worker

const AD_AND_TRACKER_PATTERNS = [
  'doubleclick.net',
  'googlesyndication.com',
  'googleadservices.com',
  'adnxs.com',
  'taboola.com',
  'outbrain.com',
  'popads.net',
  'popcash.net',
  'propellerads.com',
  'exoclick.com',
  'juicyads.com',
  'mgid.com',
  'criteo.com',
  'pubmatic.com',
  'rubiconproject.com',
  'openx.net',
  'casalemedia.com',
  'adservice.google.',
  'adsrvr.org',
  'adform.net',
  'scorecardresearch.com',
  'amazon-adsystem.com',
  'media.net',
  'revcontent.com',
  'adsterra.com',
  'trafficjunky.net',
  'clickadu.com',
  'hilltopads.net',
  'onclasrv.com'
];

// 老牌信任主站（免除一頁式關鍵字誤報與重複查 RDAP）
const TRUSTED_ESTABLISHED_ROOTS = new Set([
  'google.com', 'youtube.com', 'facebook.com', 'instagram.com', 'threads.net',
  'x.com', 'twitter.com', 'github.com', 'microsoft.com', 'live.com', 'apple.com',
  'momoshop.com.tw', 'momo.com.tw', 'pchome.com.tw', 'shopee.tw', 'shopee.com',
  'books.com.tw', 'eslite.com', 'yahoo.com', 'gamer.com.tw', 'ptt.cc',
  'dcard.tw', 'mobile01.com', 'costco.com.tw', 'pxmart.com.tw', 'carrefour.com.tw',
  'unimart.com.tw', '7-11.com.tw', 'family.com.tw', 'post.gov.tw'
]);

const TWO_LEVEL_SUFFIXES = new Set([
  'com.tw', 'org.tw', 'net.tw', 'edu.tw', 'gov.tw', 'idv.tw',
  'co.jp', 'ne.jp', 'or.jp', 'co.uk', 'org.uk', 'com.hk', 'com.sg', 'com.cn', 'com.vn'
]);

// 三類外部公開清單來源（含台灣警政署 165 官方公開資料集）
const THREAT_LIST_SOURCES = [
  {
    id: 'tw-165-rpz',
    name: '台灣 165 停止解析涉詐網站 (官方)',
    category: '防詐騙網域清單',
    type: 'csv_col1',
    url: 'https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/272D2B20-4A12-4E76-9302-0BAFFB9A1254/download',
    maxItems: 120000
  },
  {
    id: 'tw-165-invest',
    name: '台灣 165 假投資/博弈網站 (官方)',
    category: '防詐騙網域清單',
    type: 'csv_col1',
    url: 'https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/033197D4-70F4-45EB-9FB8-6D83532B999A/resource/A00B1802-6A4A-42B4-B842-B66A2D937DAE/download',
    maxItems: 50000
  },
  {
    id: 'phishing-army',
    name: 'Phishing Army Blocklist',
    category: '防詐騙網域清單',
    type: 'domain',
    url: 'https://phishing.army/download/phishing_army_blocklist.txt',
    maxItems: 12000
  },
  {
    id: 'openphish',
    name: 'OpenPhish Feed',
    category: '防詐騙網域清單',
    type: 'url_to_domain',
    url: 'https://openphish.com/feed.txt',
    maxItems: 2000
  },
  {
    id: 'feodo-ip',
    name: 'abuse.ch Feodo Tracker (C2 IP)',
    category: 'IP / 資安威脅黑名單',
    type: 'ip',
    url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt',
    maxItems: 2000
  },
  {
    id: 'blocklist-de',
    name: 'Blocklist.de (攻擊與惡意 IP)',
    category: 'IP / 資安威脅黑名單',
    type: 'ip',
    url: 'https://lists.blocklist.de/lists/all.txt',
    maxItems: 5000
  },
  {
    id: 'peter-lowe',
    name: "Peter Lowe's Ad & Tracking List",
    category: '廣告 / 追蹤過濾清單',
    type: 'hosts',
    url: 'https://pgl.yoyo.org/as/serverlist.php?hostformat=hosts&mimetype=plaintext&useip=0.0.0.0',
    maxItems: 5000
  }
];

const INTERNAL_API_HOSTS = new Set([
  'api.country.is',
  'ipwho.is',
  'rdap.org',
  'opdadm.moi.gov.tw',
  'phishing.army',
  'openphish.com',
  'feodotracker.abuse.ch',
  'lists.blocklist.de',
  'pgl.yoyo.org'
]);

const DANGEROUS_EXT_RE = /\.(exe|msi|bat|cmd|scr|vbs|ps1|pif|com|hta|jar|apk)(\?|$)/i;
const VALID_ASCII_HOST_RE = /^[a-z0-9.-]+\.[a-z0-9-]{2,}$/;

// In-memory state
const tabStates = new Map();
let geoipCache = {}; // ip -> { country: 'CN', ts: number }
let cnIpSet = {};    // ip -> true
let rdapCache = {};  // rootDomain -> { regTs: number, regDate: string, ts: number }
let blockedDomains = [];
let whitelistedDomains = [];
let threatListsData = {}; // id -> { itemsText: string, count: number, updatedAt: number|null, error: string|null }

let threatDomainMap = new Map(); // domain -> { category, listName }
let threatIpMap = new Map();     // ip -> { category, listName }
let dnrSyncedDomains = new Set();
let jitRuleCursor = 901;

const pendingLookups = new Map();
const lookupQueue = [];
let activeLookups = 0;
const MAX_CONCURRENT_LOOKUPS = 3;

const pendingRdap = new Map();
const notifyTimers = new Map();

function getDomain(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function getRegistrableRoot(domain) {
  if (!domain) return '';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(domain) || domain.includes(':')) return '';
  const parts = domain.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const lastTwo = parts.slice(-2).join('.');
  if (TWO_LEVEL_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function isTrustedEstablished(domain) {
  if (!domain) return false;
  if (domain.endsWith('.gov.tw') || domain.endsWith('.edu.tw') || domain.endsWith('.gov')) return true;
  const root = getRegistrableRoot(domain);
  return TRUSTED_ESTABLISHED_ROOTS.has(root);
}

function rebuildThreatMaps() {
  threatDomainMap = new Map();
  threatIpMap = new Map();
  for (const src of THREAT_LIST_SOURCES) {
    const entry = threatListsData[src.id];
    if (!entry) continue;
    const list = entry.itemsText
      ? entry.itemsText.split('\n')
      : Array.isArray(entry.items) ? entry.items : [];
    for (const item of list) {
      if (!item) continue;
      if (src.type === 'ip' || /^\d{1,3}(\.\d{1,3}){3}$/.test(item)) {
        if (!threatIpMap.has(item)) {
          threatIpMap.set(item, { category: src.category, listName: src.name });
        }
      } else {
        if (!threatDomainMap.has(item)) {
          threatDomainMap.set(item, { category: src.category, listName: src.name });
        }
      }
    }
  }
}

async function initStorage() {
  const data = await chrome.storage.local.get([
    'geoipCache',
    'cnIpSet',
    'rdapCache',
    'blockedDomains',
    'whitelistedDomains',
    'threatListsData'
  ]);
  geoipCache = data.geoipCache || {};
  cnIpSet = data.cnIpSet || {};
  rdapCache = data.rdapCache || {};
  blockedDomains = data.blockedDomains || [];
  whitelistedDomains = data.whitelistedDomains || [];
  threatListsData = data.threatListsData || {};
  rebuildThreatMaps();
  await syncDynamicBlockRules();
}

const storageReady = initStorage();

function isPrivateOrLocalIp(ip) {
  if (!ip) return true;
  if (ip === '::1' || ip === '0.0.0.0') return true;
  if (ip.startsWith('127.') || ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('169.254.')) return true;
  if (ip.startsWith('172.')) {
    const second = parseInt(ip.split('.')[1], 10);
    if (second >= 16 && second <= 31) return true;
  }
  const lower = ip.toLowerCase();
  if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:')) return true;
  return false;
}

function isAdDomain(domain) {
  if (!domain) return false;
  for (const pat of AD_AND_TRACKER_PATTERNS) {
    if (domain.includes(pat)) return true;
  }
  if (/^(ad|ads|adserver|track|tracker|pop|popup)\d*\./i.test(domain)) return true;
  return false;
}

function matchThreatDomain(domain) {
  if (!domain) return null;
  if (threatDomainMap.has(domain)) return { matched: domain, ...threatDomainMap.get(domain) };
  const parts = domain.split('.');
  for (let i = 1; i < parts.length - 1; i++) {
    const parent = parts.slice(i).join('.');
    if (threatDomainMap.has(parent)) return { matched: parent, ...threatDomainMap.get(parent) };
  }
  return null;
}

function createEmptyTabState(url = '') {
  const mainDomain = getDomain(url);
  return {
    url,
    mainDomain,
    rootDomain: getRegistrableRoot(mainDomain),
    domainAgeDays: null,
    domainRegDate: '',
    scamSignals: null, // { matchedGroups: number, matchedKeywords: string[], hasOrderForm: boolean }
    redirects: [],
    connections: {},
    requestCount: 0,
    totalBytes: 0,
    keyloggers: [],
    suspiciousDownloads: [],
    threatHits: [],
    updatedAt: Date.now()
  };
}

function getOrCreateTabState(tabId, url = '') {
  if (!tabStates.has(tabId)) {
    tabStates.set(tabId, createEmptyTabState(url));
  }
  const st = tabStates.get(tabId);
  if (url && !st.mainDomain) {
    st.url = url;
    st.mainDomain = getDomain(url);
    st.rootDomain = getRegistrableRoot(st.mainDomain);
  }
  return st;
}

function scheduleTabNotify(tabId) {
  if (tabId < 0) return;
  if (notifyTimers.has(tabId)) return;
  const timer = setTimeout(() => {
    notifyTimers.delete(tabId);
    const payload = buildTabSummary(tabId);
    if (!payload) return;
    chrome.tabs.sendMessage(tabId, { type: 'WEBGUARD_STATE_UPDATE', payload }).catch(() => {});
  }, 320);
  notifyTimers.set(tabId, timer);
}

// Compute One-Page Scam / Newly Registered Domain Slow-Flash Warning
function evaluateScamWarning(st) {
  if (!st.mainDomain || isTrustedEstablished(st.mainDomain)) {
    return null;
  }
  const age = st.domainAgeDays;
  // Old domains (> 365 days) are immune from keyword false positives
  if (age !== null && age > 365) {
    return null;
  }

  const sig = st.scamSignals;
  const kwGroups = sig?.matchedGroups || 0;
  const kws = sig?.matchedKeywords || [];
  const isVeryNew = age !== null && age <= 90;

  if (isVeryNew && kwGroups >= 2) {
    return {
      slowFlash: true,
      title: `疑似一頁式詐騙 (新網域 ${age} 天)`,
      detail: `網域註冊僅 ${age} 天 (${st.domainRegDate})，且頁面命中一頁式特徵：${kws.slice(0, 5).join('、')}`
    };
  }
  if (isVeryNew) {
    return {
      slowFlash: true,
      title: `新註冊網域警示 (僅 ${age} 天)`,
      detail: `RDAP 顯示 ${st.rootDomain} 註冊於 ${st.domainRegDate}（未滿 90 天），請留意釣魚或免洗詐騙網站`
    };
  }
  if (kwGroups >= 3 || (kwGroups >= 2 && sig?.hasOrderForm)) {
    const ageNote = age !== null ? `網域年齡 ${age} 天` : '網域年齡未滿一年或未知';
    return {
      slowFlash: true,
      title: '疑似一頁式購物頁',
      detail: `${ageNote}，命中特徵關鍵字：${kws.slice(0, 6).join('、')}`
    };
  }
  return null;
}

function computeStatus(st, scamWarning) {
  const hasKeylogger = st.keyloggers.length > 0;
  const hasThreatHit = st.threatHits.length > 0;
  const connList = Object.values(st.connections);
  const hasCN = connList.some((c) => c.isCN);
  const hasAd = connList.some((c) => c.isAd);
  const hasJump = st.redirects.some((r) => {
    const d1 = getDomain(r.from);
    const d2 = getDomain(r.to);
    return d1 && d2 && d1 !== d2;
  }) || st.redirects.length >= 2;
  const hasSuspiciousDownload = st.suspiciousDownloads.length > 0;

  const slowFlash = Boolean(scamWarning?.slowFlash);

  if (hasKeylogger) {
    return { level: 'red', label: '偵測側錄', reason: '發現可疑第三方鍵盤/輸入監聽', slowFlash };
  }
  if (hasThreatHit) {
    return {
      level: 'blackgold',
      label: `黑金封鎖 (${st.threatHits.length})`,
      reason: '命中 165／防詐騙／威脅IP／廣告追蹤黑名單，已直接封鎖',
      slowFlash
    };
  }
  if (hasCN) {
    return {
      level: 'black',
      label: slowFlash ? `含大陸IP · ${scamWarning.title}` : '含大陸 IP',
      reason: scamWarning ? scamWarning.detail : '偵測到連線至中國大陸 IP 節點',
      slowFlash
    };
  }
  if (scamWarning) {
    return {
      level: 'scamwarn',
      label: scamWarning.title,
      reason: scamWarning.detail,
      slowFlash: true
    };
  }
  if (hasAd || hasJump || hasSuspiciousDownload) {
    const reasons = [];
    if (hasAd) reasons.push('廣告/追蹤');
    if (hasJump) reasons.push('跨站跳板');
    if (hasSuspiciousDownload) reasons.push('可疑下載');
    return { level: 'orange', label: reasons.join(' · '), reason: reasons.join('、'), slowFlash: false };
  }
  return { level: 'green', label: '安全網站', reason: '未發現側錄、165黑名單、大陸 IP 或一頁式風險', slowFlash: false };
}

function buildTabSummary(tabId) {
  const st = tabStates.get(tabId);
  if (!st) return null;
  const scamWarning = evaluateScamWarning(st);
  const status = computeStatus(st, scamWarning);
  const connections = Object.values(st.connections).sort((a, b) => {
    if (a.isCN !== b.isCN) return a.isCN ? -1 : 1;
    if (a.isAd !== b.isAd) return a.isAd ? -1 : 1;
    return b.count - a.count;
  });
  const thirdPartyCount = connections.filter((c) => c.domain && c.domain !== st.mainDomain).length;
  const cnCount = connections.filter((c) => c.isCN).length;

  return {
    url: st.url,
    mainDomain: st.mainDomain,
    rootDomain: st.rootDomain,
    domainAgeDays: st.domainAgeDays,
    domainRegDate: st.domainRegDate,
    scamWarning,
    isHttps: st.url.startsWith('https://'),
    status,
    requestCount: st.requestCount,
    totalBytes: st.totalBytes,
    thirdPartyCount,
    cnCount,
    cnCacheCount: Object.keys(cnIpSet).length,
    geoipCacheCount: Object.keys(geoipCache).length,
    threatListTotal: threatDomainMap.size + threatIpMap.size,
    redirects: st.redirects.slice(-15),
    keyloggers: st.keyloggers.slice(-15),
    suspiciousDownloads: st.suspiciousDownloads.slice(-10),
    threatHits: st.threatHits.slice(-25),
    connections: connections.slice(0, 60),
    isWhitelisted: whitelistedDomains.includes(st.mainDomain)
  };
}

// Persist GeoIP & RDAP caches
let saveCacheTimer = null;
function scheduleCacheSave() {
  if (saveCacheTimer) return;
  saveCacheTimer = setTimeout(() => {
    saveCacheTimer = null;
    const keys = Object.keys(geoipCache);
    if (keys.length > 5000) {
      keys.sort((a, b) => (geoipCache[a].ts || 0) - (geoipCache[b].ts || 0));
      for (let i = 0; i < keys.length - 5000; i++) delete geoipCache[keys[i]];
    }
    const rKeys = Object.keys(rdapCache);
    if (rKeys.length > 3000) {
      rKeys.sort((a, b) => (rdapCache[a].ts || 0) - (rdapCache[b].ts || 0));
      for (let i = 0; i < rKeys.length - 3000; i++) delete rdapCache[rKeys[i]];
    }
    chrome.storage.local.set({ geoipCache, cnIpSet, rdapCache });
  }, 1500);
}

// RDAP Lookup (Domain Registration Age in Days, cached locally)
async function lookupDomainAge(rootDomain) {
  await storageReady;
  if (!rootDomain || isTrustedEstablished(rootDomain)) return null;

  const cached = rdapCache[rootDomain];
  if (cached && cached.regTs) {
    const ageDays = Math.max(0, Math.floor((Date.now() - cached.regTs) / 86400000));
    return { ageDays, regDate: cached.regDate };
  }
  if (pendingRdap.has(rootDomain)) return pendingRdap.get(rootDomain);

  const p = (async () => {
    try {
      const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(rootDomain)}`, {
        headers: { Accept: 'application/rdap+json, application/json' },
        signal: AbortSignal.timeout(5500)
      });
      if (!res.ok) return null;
      const json = await res.json();
      const events = Array.isArray(json?.events) ? json.events : [];
      const regEv = events.find((e) => e.eventAction === 'registration' && e.eventDate);
      if (!regEv) return null;
      const regTs = Date.parse(regEv.eventDate);
      if (Number.isNaN(regTs)) return null;
      const regDate = regEv.eventDate.slice(0, 10);
      rdapCache[rootDomain] = { regTs, regDate, ts: Date.now() };
      scheduleCacheSave();
      const ageDays = Math.max(0, Math.floor((Date.now() - regTs) / 86400000));
      return { ageDays, regDate };
    } catch {
      return null;
    } finally {
      pendingRdap.delete(rootDomain);
    }
  })();

  pendingRdap.set(rootDomain, p);
  return p;
}

async function ensureTabRdapChecked(tabId, st) {
  if (!st.rootDomain || st.domainAgeDays !== null || isTrustedEstablished(st.mainDomain)) return;
  const info = await lookupDomainAge(st.rootDomain);
  if (info) {
    st.domainAgeDays = info.ageDays;
    st.domainRegDate = info.regDate;
    scheduleTabNotify(tabId);
  }
}

async function fetchGeoIpFromNetwork(ip) {
  try {
    const res = await fetch(`https://api.country.is/${encodeURIComponent(ip)}`, {
      signal: AbortSignal.timeout(4500)
    });
    if (res.ok) {
      const json = await res.json();
      if (json && json.country) return String(json.country).toUpperCase();
    }
  } catch {}
  try {
    const res2 = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      signal: AbortSignal.timeout(4500)
    });
    if (res2.ok) {
      const json2 = await res2.json();
      if (json2 && json2.success !== false && json2.country_code) {
        return String(json2.country_code).toUpperCase();
      }
    }
  } catch {}
  return null;
}

function processLookupQueue() {
  while (activeLookups < MAX_CONCURRENT_LOOKUPS && lookupQueue.length > 0) {
    const item = lookupQueue.shift();
    activeLookups++;
    fetchGeoIpFromNetwork(item.ip)
      .then((countryCode) => {
        if (countryCode) {
          geoipCache[item.ip] = { country: countryCode, ts: Date.now() };
          if (countryCode === 'CN') cnIpSet[item.ip] = true;
          scheduleCacheSave();
        }
        item.resolve(countryCode);
      })
      .catch(() => item.resolve(null))
      .finally(() => {
        activeLookups--;
        pendingLookups.delete(item.ip);
        processLookupQueue();
      });
  }
}

async function lookupIpCountry(ip) {
  await storageReady;
  if (isPrivateOrLocalIp(ip)) return 'LOCAL';
  if (cnIpSet[ip]) return 'CN';
  if (geoipCache[ip] && geoipCache[ip].country) return geoipCache[ip].country;
  if (pendingLookups.has(ip)) return pendingLookups.get(ip);

  const promise = new Promise((resolve) => {
    lookupQueue.push({ ip, resolve });
    processLookupQueue();
  });
  pendingLookups.set(ip, promise);
  return promise;
}

// Parse external threat lists (including Taiwan 165 official CSVs)
function normalizeHostCandidate(raw) {
  let s = raw.trim().toLowerCase();
  if (!s) return '';
  if (s.includes('://')) {
    try {
      s = new URL(s).hostname.toLowerCase();
    } catch {
      s = s.replace(/^https?:\/\//, '').split('/')[0];
    }
  } else {
    s = s.split('/')[0].split(':')[0];
  }
  s = s.replace(/^\*\./, '').replace(/^www\./, '');
  if (VALID_ASCII_HOST_RE.test(s)) return s;
  return '';
}

function parseListText(text, src) {
  const lines = text.split(/\r?\n/);
  const result = [];
  const seen = new Set();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#') || line.startsWith('!') || line.startsWith(';')) continue;

    let item = '';
    if (src.type === 'csv_col1') {
      if (i === 0 && (line.includes('網域') || line.includes('網址') || line.includes('網站'))) continue;
      const cols = line.split(',');
      if (cols.length >= 2) {
        item = normalizeHostCandidate(cols[1].replace(/^"|"$/g, ''));
      }
    } else if (src.type === 'hosts') {
      const parts = line.split(/\s+/);
      const host = parts.length >= 2 ? parts[1] : parts[0];
      if (host && host !== 'localhost' && host !== '0.0.0.0' && host !== '127.0.0.1') {
        item = normalizeHostCandidate(host);
      }
    } else if (src.type === 'url_to_domain') {
      item = normalizeHostCandidate(line);
    } else if (src.type === 'ip') {
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(line)) item = line;
    } else {
      item = normalizeHostCandidate(line);
    }

    if (item && !seen.has(item)) {
      seen.add(item);
      result.push(item);
      if (result.length >= (src.maxItems || 10000)) break;
    }
  }
  return result;
}

async function updateSingleList(id) {
  const src = THREAT_LIST_SOURCES.find((s) => s.id === id);
  if (!src) return { ok: false, error: '找不到清單' };
  try {
    const res = await fetch(src.url, { signal: AbortSignal.timeout(25000), cache: 'no-store' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    const items = parseListText(text, src);
    threatListsData[src.id] = {
      itemsText: items.join('\n'),
      count: items.length,
      updatedAt: Date.now(),
      error: null
    };
    return { ok: true, count: items.length };
  } catch (err) {
    const prev = threatListsData[src.id];
    threatListsData[src.id] = {
      itemsText: prev?.itemsText || '',
      count: prev?.count || 0,
      updatedAt: prev?.updatedAt || null,
      error: err.message || '下載失敗'
    };
    return { ok: false, error: err.message };
  }
}

function getListsMetadata() {
  return THREAT_LIST_SOURCES.map((src) => {
    const entry = threatListsData[src.id];
    const count = entry?.count ?? (entry?.items ? entry.items.length : 0);
    return {
      id: src.id,
      name: src.name,
      category: src.category,
      url: src.url,
      count,
      updatedAt: entry?.updatedAt || null,
      error: entry?.error || null
    };
  });
}

const ALL_RESOURCE_TYPES = [
  'main_frame', 'sub_frame', 'stylesheet', 'script', 'image',
  'font', 'object', 'xmlhttprequest', 'ping', 'media', 'websocket', 'other'
];

async function addJitBlockRule(target) {
  if (dnrSyncedDomains.has(target)) return;
  dnrSyncedDomains.add(target);
  const id = jitRuleCursor++;
  if (jitRuleCursor > 999) jitRuleCursor = 901;
  try {
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [id],
      addRules: [{
        id,
        priority: 2,
        action: { type: 'block' },
        condition: { urlFilter: `||${target}^`, resourceTypes: ALL_RESOURCE_TYPES }
      }]
    });
  } catch {}
}

async function syncDynamicBlockRules() {
  dnrSyncedDomains = new Set();
  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((r) => r.id);

    const addRules = [];
    let ruleId = 1;

    // 1..900: User manually blocked domains
    for (const domain of blockedDomains) {
      if (ruleId > 900) break;
      dnrSyncedDomains.add(domain);
      addRules.push({
        id: ruleId++,
        priority: 3,
        action: { type: 'block' },
        condition: { urlFilter: `||${domain}^`, resourceTypes: ALL_RESOURCE_TYPES }
      });
    }

    // 1001..maxRules: Pre-loaded top slice of external threat lists (901..999 reserved for JIT 150k hits)
    ruleId = 1001;
    const maxRulesLimit = Math.min(
      chrome.declarativeNetRequest.MAX_NUMBER_OF_DYNAMIC_RULES || 25000,
      25000
    );

    const combinedTargets = new Set();
    for (const domain of threatDomainMap.keys()) {
      if (!INTERNAL_API_HOSTS.has(domain)) combinedTargets.add(domain);
    }
    for (const ip of threatIpMap.keys()) {
      combinedTargets.add(ip);
    }

    for (const target of combinedTargets) {
      if (ruleId >= maxRulesLimit) break;
      dnrSyncedDomains.add(target);
      addRules.push({
        id: ruleId++,
        priority: 1,
        action: { type: 'block' },
        condition: { urlFilter: `||${target}^`, resourceTypes: ALL_RESOURCE_TYPES }
      });
    }

    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
  } catch {
    try {
      const existing = await chrome.declarativeNetRequest.getDynamicRules();
      const removeRuleIds = existing.map((r) => r.id);
      const fallbackRules = [];
      let id = 1;
      for (const domain of blockedDomains) {
        if (id > 900) break;
        dnrSyncedDomains.add(domain);
        fallbackRules.push({
          id: id++,
          priority: 3,
          action: { type: 'block' },
          condition: { urlFilter: `||${domain}^`, resourceTypes: ALL_RESOURCE_TYPES }
        });
      }
      id = 1001;
      for (const target of threatDomainMap.keys()) {
        if (id > 4800) break;
        dnrSyncedDomains.add(target);
        fallbackRules.push({
          id: id++,
          priority: 1,
          action: { type: 'block' },
          condition: { urlFilter: `||${target}^`, resourceTypes: ALL_RESOURCE_TYPES }
        });
      }
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules: fallbackRules });
    } catch {}
  }
}

// Reset tab state on main frame navigation start & trigger RDAP age check
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0 || details.tabId < 0) return;
  if (!details.url.startsWith('http')) return;
  const st = createEmptyTabState(details.url);
  tabStates.set(details.tabId, st);
  ensureTabRdapChecked(details.tabId, st);
});

// Check all 150k+ domains in real time (even beyond DNR static cap -> JIT block!)
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (details.tabId < 0) return;
    const domain = getDomain(details.url);
    if (!domain || INTERNAL_API_HOSTS.has(domain)) return;

    const hit = matchThreatDomain(domain) || (threatIpMap.has(domain) ? { matched: domain, ...threatIpMap.get(domain) } : null);
    if (hit) {
      addJitBlockRule(hit.matched);
      const st = getOrCreateTabState(details.tabId, details.type === 'main_frame' ? details.url : '');
      const exists = st.threatHits.some((h) => h.target === domain);
      if (!exists) {
        st.threatHits.push({
          target: domain,
          category: hit.category,
          listName: hit.listName,
          blocked: true,
          ts: Date.now()
        });
        scheduleTabNotify(details.tabId);
      }
    }
  },
  { urls: ['<all_urls>'] }
);

chrome.webRequest.onBeforeRedirect.addListener(
  (details) => {
    if (details.tabId < 0) return;
    if (details.type !== 'main_frame' && details.type !== 'sub_frame') return;
    const st = getOrCreateTabState(details.tabId, details.url);
    st.redirects.push({
      from: details.url,
      to: details.redirectUrl,
      statusCode: details.statusCode,
      ts: Date.now()
    });
    if (details.type === 'main_frame' && details.redirectUrl) {
      st.url = details.redirectUrl;
      st.mainDomain = getDomain(details.redirectUrl);
      st.rootDomain = getRegistrableRoot(st.mainDomain);
      st.domainAgeDays = null;
      ensureTabRdapChecked(details.tabId, st);
    }
    scheduleTabNotify(details.tabId);
  },
  { urls: ['<all_urls>'] }
);

chrome.webRequest.onCompleted.addListener(
  async (details) => {
    if (details.tabId < 0) return;
    const domain = getDomain(details.url);
    if (!domain || INTERNAL_API_HOSTS.has(domain)) return;

    const st = getOrCreateTabState(details.tabId, details.type === 'main_frame' ? details.url : '');
    if (details.type === 'main_frame') {
      st.url = details.url;
      st.mainDomain = domain;
      st.rootDomain = getRegistrableRoot(domain);
      ensureTabRdapChecked(details.tabId, st);
    }

    st.requestCount += 1;

    let bytes = 0;
    if (details.responseHeaders) {
      const cl = details.responseHeaders.find((h) => h.name.toLowerCase() === 'content-length');
      if (cl && cl.value) bytes = parseInt(cl.value, 10) || 0;
    }
    st.totalBytes += bytes;

    if (details.ip && threatIpMap.has(details.ip)) {
      const hit = threatIpMap.get(details.ip);
      addJitBlockRule(details.ip);
      const exists = st.threatHits.some((h) => h.target === details.ip);
      if (!exists) {
        st.threatHits.push({
          target: `${domain} (${details.ip})`,
          category: hit.category,
          listName: hit.listName,
          blocked: true,
          ts: Date.now()
        });
      }
    }

    if (!st.connections[domain]) {
      st.connections[domain] = {
        domain,
        ip: details.ip || '',
        countryCode: '',
        isCN: false,
        isAd: isAdDomain(domain),
        count: 0,
        bytes: 0,
        types: []
      };
    }

    const conn = st.connections[domain];
    conn.count += 1;
    conn.bytes += bytes;
    if (details.ip) conn.ip = details.ip;
    if (!conn.types.includes(details.type)) conn.types.push(details.type);

    scheduleTabNotify(details.tabId);

    if (details.ip && !conn.countryCode) {
      const countryCode = await lookupIpCountry(details.ip);
      if (countryCode) {
        conn.countryCode = countryCode;
        conn.isCN = countryCode === 'CN';
        scheduleTabNotify(details.tabId);
      }
    }
  },
  { urls: ['<all_urls>'] },
  ['responseHeaders']
);

chrome.downloads.onCreated.addListener((item) => {
  const nameOrUrl = item.filename || item.url || '';
  if (DANGEROUS_EXT_RE.test(nameOrUrl)) {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs && tabs[0]) {
        const st = getOrCreateTabState(tabs[0].id, tabs[0].url);
        st.suspiciousDownloads.push({
          filename: item.filename || item.url.split('/').pop() || 'unknown',
          url: item.url,
          ts: Date.now()
        });
        scheduleTabNotify(tabs[0].id);
      }
    });
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabStates.delete(tabId);
  if (notifyTimers.has(tabId)) {
    clearTimeout(notifyTimers.get(tabId));
    notifyTimers.delete(tabId);
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !msg.type) return;

  if (msg.type === 'WEBGUARD_GET_STATE') {
    const tabId = msg.tabId ?? sender.tab?.id;
    storageReady.then(() => {
      if (tabId !== undefined) {
        const st = getOrCreateTabState(tabId, sender.tab?.url || '');
        ensureTabRdapChecked(tabId, st);
        sendResponse({ ok: true, payload: buildTabSummary(tabId) });
      } else {
        sendResponse({ ok: false });
      }
    });
    return true;
  }

  if (msg.type === 'WEBGUARD_PAGE_SCAM_SIGNALS' && sender.tab?.id >= 0) {
    const st = getOrCreateTabState(sender.tab.id, sender.tab.url);
    st.scamSignals = {
      matchedGroups: msg.matchedGroups || 0,
      matchedKeywords: msg.matchedKeywords || [],
      hasOrderForm: Boolean(msg.hasOrderForm)
    };
    ensureTabRdapChecked(sender.tab.id, st);
    scheduleTabNotify(sender.tab.id);
    return false;
  }

  if (msg.type === 'WEBGUARD_KEYLOGGER_ALERT' && sender.tab?.id >= 0) {
    const st = getOrCreateTabState(sender.tab.id, sender.tab.url);
    const exists = st.keyloggers.some(
      (k) => k.scriptUrl === msg.scriptUrl && k.eventType === msg.eventType
    );
    if (!exists) {
      st.keyloggers.push({
        eventType: msg.eventType,
        targetDesc: msg.targetDesc,
        scriptUrl: msg.scriptUrl,
        ts: Date.now()
      });
      scheduleTabNotify(sender.tab.id);
    }
    return false;
  }

  if (msg.type === 'WEBGUARD_OPEN_LISTS_PAGE') {
    chrome.tabs.create({ url: chrome.runtime.getURL('lists.html') });
    sendResponse({ ok: true });
    return false;
  }

  if (msg.type === 'WEBGUARD_GET_LISTS_INFO') {
    storageReady.then(() => {
      sendResponse({
        ok: true,
        lists: getListsMetadata(),
        totalDomains: threatDomainMap.size,
        totalIps: threatIpMap.size,
        blockedDomains
      });
    });
    return true;
  }

  if (msg.type === 'WEBGUARD_UPDATE_LIST') {
    storageReady.then(async () => {
      if (msg.id === 'all') {
        for (const src of THREAT_LIST_SOURCES) {
          await updateSingleList(src.id);
        }
      } else {
        await updateSingleList(msg.id);
      }
      await chrome.storage.local.set({ threatListsData });
      rebuildThreatMaps();
      await syncDynamicBlockRules();
      sendResponse({
        ok: true,
        lists: getListsMetadata(),
        totalDomains: threatDomainMap.size,
        totalIps: threatIpMap.size,
        blockedDomains
      });
    });
    return true;
  }

  if (msg.type === 'WEBGUARD_SEARCH_LIST') {
    const q = (msg.query || '').toLowerCase().trim();
    storageReady.then(() => {
      if (!q) {
        sendResponse({ ok: true, matches: [] });
        return;
      }
      const matches = [];
      for (const [domain, info] of threatDomainMap.entries()) {
        if (domain.includes(q)) {
          matches.push({ target: domain, ...info });
          if (matches.length >= 50) break;
        }
      }
      if (matches.length < 50) {
        for (const [ip, info] of threatIpMap.entries()) {
          if (ip.includes(q)) {
            matches.push({ target: ip, ...info });
            if (matches.length >= 50) break;
          }
        }
      }
      sendResponse({ ok: true, matches });
    });
    return true;
  }

  if (msg.type === 'WEBGUARD_BLOCK_DOMAIN') {
    const domain = (msg.domain || '').toLowerCase().trim();
    if (!domain) {
      sendResponse({ ok: false });
      return false;
    }
    storageReady.then(async () => {
      if (!blockedDomains.includes(domain)) {
        blockedDomains.push(domain);
        await chrome.storage.local.set({ blockedDomains });
        await syncDynamicBlockRules();
      }
      sendResponse({ ok: true, blockedDomains });
    });
    return true;
  }

  if (msg.type === 'WEBGUARD_UNBLOCK_DOMAIN') {
    const domain = (msg.domain || '').toLowerCase().trim();
    storageReady.then(async () => {
      blockedDomains = blockedDomains.filter((d) => d !== domain);
      await chrome.storage.local.set({ blockedDomains });
      await syncDynamicBlockRules();
      sendResponse({ ok: true, blockedDomains });
    });
    return true;
  }

  if (msg.type === 'WEBGUARD_TOGGLE_WHITELIST') {
    const domain = (msg.domain || '').toLowerCase().trim();
    storageReady.then(async () => {
      if (whitelistedDomains.includes(domain)) {
        whitelistedDomains = whitelistedDomains.filter((d) => d !== domain);
      } else if (domain) {
        whitelistedDomains.push(domain);
      }
      await chrome.storage.local.set({ whitelistedDomains });
      if (sender.tab?.id >= 0) scheduleTabNotify(sender.tab.id);
      sendResponse({ ok: true, whitelistedDomains });
    });
    return true;
  }

  if (msg.type === 'WEBGUARD_GET_SETTINGS') {
    storageReady.then(() => {
      sendResponse({
        ok: true,
        blockedDomains,
        whitelistedDomains,
        cnCacheCount: Object.keys(cnIpSet).length,
        geoipCacheCount: Object.keys(geoipCache).length,
        rdapCacheCount: Object.keys(rdapCache).length,
        threatListTotal: threatDomainMap.size + threatIpMap.size
      });
    });
    return true;
  }

  if (msg.type === 'WEBGUARD_CLEAR_GEOIP_CACHE') {
    storageReady.then(async () => {
      geoipCache = {};
      cnIpSet = {};
      rdapCache = {};
      await chrome.storage.local.set({ geoipCache, cnIpSet, rdapCache });
      sendResponse({ ok: true });
    });
    return true;
  }
});
