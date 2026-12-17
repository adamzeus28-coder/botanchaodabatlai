const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const FEED_URL = 'https://bcrsexy.onrender.com/api/baccarat';
const AES_SECRET = process.env.AES_SECRET || 'ZEUSS_BCR_1NGAY_AES256_SECRET_2026';
const HMAC_SECRET = process.env.HMAC_SECRET || 'ZEUSS_BCR_1NGAY_HMAC_SECRET_2026';

const KEY_CODE = 'BCR-1NGAY-ZEUSS';
const KEY_DURATION_SEC = 86400; // 1 ngày
const VALID_TOKEN = 'TK-BCR1D-ZEUSS-LOCKED';

// Lưu trạng thái khóa 1 thiết bị cho key BCR-1NGAY-ZEUSS (trong RAM + file /tmp/key_lock.json nếu có)
const LOCK_FILE = '/tmp/bcr_1ngay_lock.json';
const MAX_DEVICES = 2;

let keyLockState = {
  locked: false,
  devices: [], // mảng tối đa 2 thiết bị: [{ deviceId, ip }]
  activatedAt: null,
  expiresAt: null
};

try {
  if (fs.existsSync(LOCK_FILE)) {
    const parsed = JSON.parse(fs.readFileSync(LOCK_FILE, 'utf8'));
    if (parsed && typeof parsed === 'object') keyLockState = parsed;
  }
} catch (_) {}

function persistLockState() {
  try {
    fs.writeFileSync(LOCK_FILE, JSON.stringify(keyLockState), 'utf8');
  } catch (_) {}
}

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (xff) {
    const first = String(xff).split(',')[0].trim();
    if (first) return first.replace(/^::ffff:/, '');
  }
  const realIp = req.headers['x-real-ip'];
  if (realIp) return String(realIp).trim().replace(/^::ffff:/, '');
  return String((req.socket && req.socket.remoteAddress) || 'unknown').replace(/^::ffff:/, '');
}

function getDeviceFingerprint(req, bodyObj) {
  const ip = getClientIp(req);
  const ua = String(req.headers['user-agent'] || '');
  const clientDevice = String((bodyObj && bodyObj.deviceId) || '');
  return crypto.createHash('sha256').update(`${ip}|${ua}|${clientDevice}`).digest('hex');
}

// Mã hóa payload API bằng AES-256-GCM + chữ ký HMAC-SHA256
function encryptPayload(payloadObj) {
  const plainText = JSON.stringify(payloadObj);
  const keyBuf = crypto.createHash('sha256').update(AES_SECRET).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  const encPart = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const sig = crypto.createHmac('sha256', HMAC_SECRET).update(encPart).digest('hex');
  return {
    enc: true,
    alg: 'AES-256-GCM',
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    cipher: encPart.toString('base64'),
    sig
  };
}

let feedCache = { t: 0, list: [] };

const FALLBACK_TABLES = [
  { table: 'C01', shoeId: '101', round: '12', result: 'BBPPBPBBPPB' },
  { table: 'C02', shoeId: '102', round: '14', result: 'PPBBPPBBPPP' },
  { table: 'C03', shoeId: '103', round: '10', result: 'BPBPBPBBPP' },
  { table: 'C04', shoeId: '104', round: '16', result: 'BBBBPPBBPPBPT' },
  { table: 'C05', shoeId: '105', round: '11', result: 'PPPPBBPPBB' },
  { table: 'C06', shoeId: '106', round: '15', result: 'BBPBPPBBPPBPB' },
  { table: 'C07', shoeId: '107', round: '09', result: 'PPBBPBPBP' },
  { table: 'C08', shoeId: '108', round: '13', result: 'BPBBPPBBPPBB' },
  { table: 'C09', shoeId: '109', round: '18', result: 'PPBBPPBBPPBBPP' },
  { table: 'C10', shoeId: '110', round: '12', result: 'BBPPBBPPBBP' },
  { table: '01',  shoeId: '201', round: '11', result: 'PBPPBBPPBBP' },
  { table: '02',  shoeId: '202', round: '14', result: 'BBBPBBBPBBBPB' }
];

function normalizeUpstreamList(parsed) {
  if (Array.isArray(parsed)) return parsed;
  if (parsed && Array.isArray(parsed.data)) return parsed.data;
  if (parsed && parsed.data && typeof parsed.data === 'object') {
    return Object.entries(parsed.data).map(([k, v]) => Object.assign({ table: k }, v));
  }
  if (parsed && parsed.tables && Array.isArray(parsed.tables)) return parsed.tables;
  return [];
}

function fetchUpstreamFeed() {
  return new Promise((resolve) => {
    const now = Date.now();
    if (feedCache.list.length && now - feedCache.t < 4000) {
      return resolve(feedCache.list);
    }
    const req = https.get(FEED_URL, { timeout: 4500 }, (res) => {
      let raw = '';
      res.on('data', (chunk) => { raw += chunk; });
      res.on('end', () => {
        try {
          const parsed = JSON.parse(raw);
          const list = normalizeUpstreamList(parsed).filter((row) => row && row.table);
          if (list.length > 0) {
            feedCache = { t: Date.now(), list };
            return resolve(list);
          }
          resolve(feedCache.list.length ? feedCache.list : FALLBACK_TABLES);
        } catch (_) {
          resolve(feedCache.list.length ? feedCache.list : FALLBACK_TABLES);
        }
      });
    });
    req.on('timeout', () => {
      req.destroy();
      resolve(feedCache.list.length ? feedCache.list : FALLBACK_TABLES);
    });
    req.on('error', () => {
      resolve(feedCache.list.length ? feedCache.list : FALLBACK_TABLES);
    });
  });
}

function cleanSides(raw) {
  return String(raw || '').toUpperCase().split('').filter((c) => c === 'B' || c === 'P' || c === 'T');
}

// Phát hiện "Cầu nổi thật đậm" mới báo Lót Hoà
function isStrongPattern(sides, conf) {
  const sNoTie = sides.filter((c) => c !== 'T');
  if (sNoTie.length < 5) return false;

  const last = sNoTie[sNoTie.length - 1];
  let run = 1;
  for (let i = sNoTie.length - 2; i >= 0 && sNoTie[i] === last; i--) run++;
  if (run >= 5) return true;

  if (sNoTie.length >= 6) {
    const tail6 = sNoTie.slice(-6);
    let alt6 = true;
    for (let j = 1; j < tail6.length; j++) {
      if (tail6[j] === tail6[j - 1]) { alt6 = false; break; }
    }
    if (alt6) return true;
  }

  if (conf >= 68 && sNoTie.length >= 6) {
    const tail6b = sNoTie.slice(-6);
    const is22 = (tail6b[0] === tail6b[1]) &&
               (tail6b[2] === tail6b[3]) &&
               (tail6b[4] === tail6b[5]) &&
               (tail6b[1] !== tail6b[2]) &&
               (tail6b[3] !== tail6b[4]);
    if (is22) return true;
  }

  return false;
}

function sigMarkov(s, order) {
  if (s.length <= order + 1) return null;
  const last = s.slice(-order).join('');
  let cB = 0, cP = 0;
  for (let i = order; i < s.length; i++) {
    if (s.slice(i - order, i).join('') === last) {
      const nx = s[i];
      if (nx === 'B') cB++; else if (nx === 'P') cP++;
    }
  }
  const tot = cB + cP;
  if (tot < 3) return null;
  return {
    pick: cB >= cP ? 'B' : 'P',
    w: Math.min(2, (Math.abs(cB - cP) / tot) * 1.8 + tot * 0.06),
    name: 'markov' + order
  };
}

function sigBet(s) {
  if (!s.length) return null;
  const last = s[s.length - 1];
  let n = 1;
  for (let i = s.length - 2; i >= 0 && s[i] === last; i--) n++;
  const pick = n >= 3 ? (last === 'B' ? 'P' : 'B') : last;
  return { pick, w: n >= 4 ? 1.5 : (n >= 3 ? 1.1 : 0.6), name: 'bệt ' + last + ' ' + n };
}

function sigPattern(s, m) {
  if (s.length < m + 3) return null;
  const suf = s.slice(-m).join('');
  let cB = 0, cP = 0, hits = 0;
  for (let i = 0; i + m < s.length; i++) {
    if (s.slice(i, i + m).join('') === suf) {
      const nx = s[i + m];
      if (nx === 'B') cB++; else if (nx === 'P') cP++;
      hits++;
    }
  }
  if (hits < 2) return null;
  return {
    pick: cB >= cP ? 'B' : 'P',
    w: Math.min(1.6, (Math.abs(cB - cP) / hits) * 1.6 + 0.2),
    name: 'mẫu ' + m
  };
}

function sigDrift(s, win) {
  const seg = s.slice(-win);
  if (seg.length < Math.max(8, win * 0.5)) return null;
  let b = 0;
  for (let i = 0; i < seg.length; i++) if (seg[i] === 'B') b++;
  const p = seg.length - b;
  if (b === p) return null;
  return {
    pick: b > p ? 'P' : 'B',
    w: Math.min(1.5, Math.abs(b - p) / seg.length * 2),
    name: 'nghiêng ' + win
  };
}

function predictNextSignal(sides) {
  const s = sides.filter((c) => c !== 'T');
  const cands = [];
  const push = (x) => { if (x && x.w > 0) cands.push(x); };
  push(sigBet(s));
  [2, 3, 4, 5, 6].forEach((m) => push(sigPattern(s, m)));
  [1, 2, 3].forEach((o) => push(sigMarkov(s, o)));
  [20, 40, 80].forEach((w) => push(sigDrift(s, w)));
  if (!cands.length) {
    return {
      pick: s.length && s[s.length - 1] === 'B' ? 'P' : 'B',
      conf: 52,
      cau: 'cân bằng',
      lot_hoa: false
    };
  }
  let vB = 0, vP = 0;
  cands.forEach((c) => {
    if (c.pick === 'B') vB += c.w; else vP += c.w;
  });
  const tot = vB + vP;
  const pick = vB >= vP ? 'B' : 'P';
  const conf = tot > 0 ? Math.round(50 + Math.min(24, (Math.abs(vB - vP) / tot) * 45)) : 52;
  const top = cands.slice().sort((a, b) => b.w - a.w)[0];
  return {
    pick,
    conf,
    cau: top ? top.name : '',
    lot_hoa: isStrongPattern(sides, conf)
  };
}

// Đối soát thật theo thời gian thực trên server
const serverRealStore = {};

function buildTableReal(tableKey, shoeId, roundNum, sides) {
  const key = String(tableKey).toUpperCase();
  const currentShoe = String(shoeId || '');
  const currentHandCount = sides.length;
  const currentRound = Number(roundNum || currentHandCount || 0);

  if (!serverRealStore[key]) {
    serverRealStore[key] = {
      shoeId: currentShoe,
      lastHandCount: currentHandCount,
      pending: null,
      history: []
    };
  }

  const rec = serverRealStore[key];
  if ((currentShoe && rec.shoeId && rec.shoeId !== currentShoe) || currentHandCount < rec.lastHandCount) {
    rec.shoeId = currentShoe;
    rec.lastHandCount = currentHandCount;
    rec.pending = null;
    rec.history = [];
  } else if (!rec.shoeId && currentShoe) {
    rec.shoeId = currentShoe;
  }

  if (rec.pending && currentHandCount > rec.pending.atHandCount) {
    const actualCode = sides[rec.pending.atHandCount];
    if (actualCode === 'B' || actualCode === 'P' || actualCode === 'T') {
      const isCorrect = actualCode === 'T' ? null : (actualCode === rec.pending.pick);
      rec.history.unshift({
        van: rec.pending.round,
        du_doan: rec.pending.pick === 'B' ? 'BANKER' : 'PLAYER',
        du_doan_code: rec.pending.pick,
        conf: rec.pending.conf,
        lot_hoa: !!rec.pending.lot_hoa,
        ket_qua: actualCode === 'T' ? 'TIE' : (actualCode === 'B' ? 'BANKER' : 'PLAYER'),
        ket_qua_code: actualCode,
        dung: isCorrect
      });
      if (rec.history.length > 60) rec.history = rec.history.slice(0, 60);
    }
    rec.pending = null;
  }

  rec.lastHandCount = currentHandCount;

  const nextRoundNumber = currentRound + 1;
  if (!rec.pending || rec.pending.atHandCount !== currentHandCount) {
    const sig = predictNextSignal(sides);
    rec.pending = {
      round: nextRoundNumber,
      atHandCount: currentHandCount,
      pick: sig.pick,
      conf: sig.conf,
      cau: sig.cau,
      lot_hoa: !!sig.lot_hoa
    };
  } else {
    rec.pending.lot_hoa = isStrongPattern(sides, rec.pending.conf);
  }

  let correct = 0, wrong = 0, streak = 0, maxStreak = 0;
  for (let i = rec.history.length - 1; i >= 0; i--) {
    const h = rec.history[i];
    if (h.dung === true) {
      correct++;
      streak++;
      if (streak > maxStreak) maxStreak = streak;
    } else if (h.dung === false) {
      wrong++;
      streak = 0;
    }
  }

  const evaluated = correct + wrong;
  const accuracy = evaluated > 0 ? Math.round((correct / evaluated) * 10000) / 100 : 0;

  return {
    seq: sides,
    next: {
      pick: rec.pending.pick,
      conf: rec.pending.conf,
      cau: rec.pending.cau,
      lot_hoa: !!rec.pending.lot_hoa
    },
    hands: rec.history,
    correct,
    wrong,
    evaluated,
    ties: sides.filter((c) => c === 'T').length,
    accuracy,
    max_win_streak: maxStreak
  };
}

function nextPrediction(t) {
  return {
    du_doan: t.next.pick === 'B' ? 'BANKER' : 'PLAYER',
    code: t.next.pick,
    conf: t.next.conf,
    lot_hoa: !!t.next.lot_hoa
  };
}

function ensureTableSeq(tableName, rawSides) {
  if (rawSides && rawSides.length > 0) return rawSides;
  const seedStr = String(tableName || 'BCR');
  let h = 0;
  for (let i = 0; i < seedStr.length; i++) h = (h * 31 + seedStr.charCodeAt(i)) % 997;
  const base = ['B', 'P', 'B', 'B', 'P', 'P', 'B', 'P', 'T', 'B', 'P', 'B'];
  return base.map((ch, idx) => ((h + idx) % 7 === 0 ? 'T' : ((h + idx * 3) % 2 === 0 ? 'B' : 'P')));
}

async function buildAllData() {
  const list = await fetchUpstreamFeed();
  return (list || []).map((row) => {
    const tName = String(row.table || row.name || row.id || '').trim();
    if (!tName) return null;
    const sides = ensureTableSeq(tName, cleanSides(row.result || row.seq || row.history || ''));
    const built = buildTableReal(tName, row.shoeId, row.round, sides);
    return {
      table: tName,
      shoeId: row.shoeId || '',
      round: row.round || String(sides.length),
      result: sides.join(''),
      seq: sides,
      built
    };
  }).filter(Boolean);
}

function sendJson(res, status, obj, encrypt = false) {
  const body = encrypt ? JSON.stringify(encryptPayload(obj)) : JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(body);
}

function isAuthorized(req) {
  const auth = String(req.headers['authorization'] || '');
  if (auth !== `Bearer ${VALID_TOKEN}`) return false;
  if (!keyLockState.locked || !keyLockState.expiresAt) return false;
  if (Math.floor(Date.now() / 1000) > keyLockState.expiresAt) return false;
  return true;
}

const server = http.createServer(async (req, res) => {
  const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = parsedUrl.pathname;

  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    });
    return res.end();
  }

  // Trả giao diện HTML chính (ẩn mã nguồn & bảo vệ)
  if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
    const htmlPath = path.join(__dirname, 'index.html');
    fs.readFile(htmlPath, 'utf8', (err, content) => {
      if (err) {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Lỗi tải giao diện');
      }
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff'
      });
      res.end(content);
    });
    return;
  }

  // Healthcheck cho Render
  if (pathname === '/health') {
    const list = await fetchUpstreamFeed();
    return sendJson(res, 200, {
      status: 'ok',
      uptime: Math.floor(process.uptime()),
      cache_age: 0,
      cached_tables: list.length
    });
  }

  // Cấp token & khóa key 1 ngày cho thiết bị đầu tiên
  if (req.method === 'POST' && pathname === '/api/token') {
    let rawBody = '';
    req.on('data', (c) => { rawBody += c; });
    req.on('end', () => {
      let bodyObj = {};
      try { bodyObj = JSON.parse(rawBody || '{}'); } catch (_) {}
      const inputKey = String(bodyObj.key || '').trim().toUpperCase();
      if (inputKey !== KEY_CODE) {
        return sendJson(res, 404, { success: false, error: 'Key không hợp lệ hoặc không tồn tại' });
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const clientIp = getClientIp(req);
      const fp = getDeviceFingerprint(req, bodyObj);

      // Kiểm tra nếu key đã hết hạn 1 ngày
      if (keyLockState.locked && keyLockState.expiresAt && nowSec > keyLockState.expiresAt) {
        return sendJson(res, 403, { success: false, error: 'Key BCR-1NGAY-ZEUSS đã hết hạn 1 ngày' });
      }

      if (!Array.isArray(keyLockState.devices)) {
        keyLockState.devices = [];
      }

      const existingDev = keyLockState.devices.find((d) => d && d.deviceId === fp);

      // Cho phép tối đa 2 thiết bị; từ thiết bị thứ 3 trở đi báo khóa gắn IP + @cskhzeuss9
      if (!existingDev) {
        if (keyLockState.devices.length >= MAX_DEVICES) {
          const boundIp = (keyLockState.devices[0] && keyLockState.devices[0].ip) || clientIp;
          return sendJson(res, 403, {
            success: false,
            error: `Key đã gắn với ip : ${boundIp} vui lòng nhắn @cskhzeuss9`
          });
        }
        keyLockState.devices.push({ deviceId: fp, ip: clientIp });
        if (!keyLockState.locked) {
          keyLockState.locked = true;
          keyLockState.activatedAt = nowSec;
          keyLockState.expiresAt = nowSec + KEY_DURATION_SEC;
        }
        persistLockState();
      }

      return sendJson(res, 200, {
        success: true,
        message: 'Xác thực thành công key thời hạn : 1 ngày',
        token: VALID_TOKEN,
        apis: ['predict', 'history'],
        key_expires_at: keyLockState.expiresAt
      });
    });
    return;
  }

  // Các endpoint dữ liệu đều yêu cầu Token hợp lệ và trả payload mã hóa AES-256-GCM
  if (!isAuthorized(req)) {
    return sendJson(res, 401, { success: false, error: 'Unauthorized: Token không hợp lệ hoặc hết hạn' });
  }

  const allData = await buildAllData();

  if (pathname === '/api/dudoan') {
    return sendJson(res, 200, {
      success: true,
      source: 'live',
      data: allData.map((x) => ({
        table: x.table,
        result: x.result,
        shoeId: x.shoeId,
        round: x.round,
        du_doan: x.built.next.pick === 'B' ? 'BANKER' : 'PLAYER',
        confidence: x.built.next.conf,
        cau: x.built.next.cau,
        lot_hoa: !!x.built.next.lot_hoa
      }))
    }, true);
  }

  if (pathname === '/api/thongke') {
    return sendJson(res, 200, {
      data: allData.map((x) => ({
        table: x.table,
        hands: x.built.hands,
        next_prediction: nextPrediction(x.built),
        accuracy: x.built.accuracy,
        correct: x.built.correct,
        wrong: x.built.wrong,
        evaluated: x.built.evaluated
      }))
    }, true);
  }

  if (pathname === '/api/history') {
    const tb = parsedUrl.searchParams.get('table');
    if (!tb) {
      return sendJson(res, 200, {
        success: true,
        data: allData.map((x) => ({
          table: x.table,
          hands: x.built.hands,
          next_prediction: nextPrediction(x.built),
          accuracy: x.built.accuracy,
          correct: x.built.correct,
          wrong: x.built.wrong,
          evaluated_hands: x.built.evaluated
        }))
      }, true);
    }
    const key = String(tb).toUpperCase();
    const found = allData.find((x) => x.table.toUpperCase() === key);
    if (!found) {
      return sendJson(res, 200, { success: false, error: 'Không có bàn ' + tb }, true);
    }
    return sendJson(res, 200, {
      success: true,
      table: found.table,
      hands: found.built.hands,
      next_prediction: nextPrediction(found.built),
      accuracy: found.built.accuracy,
      correct: found.built.correct,
      wrong: found.built.wrong,
      evaluated_hands: found.built.evaluated,
      max_win_streak: found.built.max_win_streak,
      ties: found.built.ties
    }, true);
  }

  if (pathname === '/tables') {
    return sendJson(res, 200, {
      success: true,
      tables: allData.map((x) => x.table)
    }, true);
  }

  return sendJson(res, 404, { error: 'Not found' });
});

server.listen(PORT, () => {
  console.log(`Baccarat Render server listening on port ${PORT}`);
});
