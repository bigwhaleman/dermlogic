// dermlogic/server/api.ts
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

// dermlogic/server/moderation.ts
var ZERO_WIDTH_RE = /[\u200B-\u200F\uFEFF\u00AD\u2060-\u206F\u034F\u180E]/g;
var CONTROL_CHARS_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
var COMPACT_STRIP_RE = /[\s`~!@#$%^&*()\-_=+\[\]{}\\|;:'",.<>/?·•—–…～￥¥！？。，、；：“”‘’（）【】《》「」『』〈〉➕➖✖️➗⭐✨🔥❤️❤💕👉👇👆📱☎📞💬🟢🐧✈⚡🌟💎🎯🔒]+/gu;
function fullWidthToHalfWidth(str) {
  let out = "";
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code === 12288) {
      out += " ";
    } else if (code >= 65281 && code <= 65374) {
      out += String.fromCharCode(code - 65248);
    } else {
      out += str[i];
    }
  }
  return out;
}
function normalizeForModeration(input) {
  const cleaned = fullWidthToHalfWidth(String(input ?? "")).replace(ZERO_WIDTH_RE, "").replace(CONTROL_CHARS_RE, "").toLowerCase().trim();
  const normalized = cleaned.replace(/\s+/g, " ");
  const compact = cleaned.replace(COMPACT_STRIP_RE, "");
  return { normalized, compact };
}
function sanitizeDisplayText(text, maxLen = 2e3) {
  const cleaned = String(text ?? "").replace(ZERO_WIDTH_RE, "").replace(CONTROL_CHARS_RE, "").replace(/\r\n?/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
  return cleaned.slice(0, Math.max(0, maxLen));
}
function buildRedactedSnippet(fields, maxLen = 100) {
  const joined = Object.values(fields).map((v) => sanitizeDisplayText(v, 160)).filter(Boolean).join(" | ");
  return joined.replace(/\d{6,}/g, (m) => `${m.slice(0, 2)}****${m.slice(-2)}`).slice(0, maxLen);
}
var MODERATION_RULES = [
  // 1. 隐私泄露（身份证号、银行卡号）
  {
    id: "privacy_id_card",
    category: "privacy_leak",
    reason: "\u68C0\u6D4B\u5230\u7591\u4F3C\u4E2A\u4EBA\u8EAB\u4EFD\u8BC1\u53F7\uFF0C\u8BF7\u52FF\u516C\u5F00\u53D1\u5E03\u4E2A\u4EBA\u654F\u611F\u9690\u79C1\u4FE1\u606F",
    normalizedPatterns: [
      /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9x](?!\d)/i
    ],
    compactPatterns: [
      /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9x](?!\d)/i
    ]
  },
  {
    id: "privacy_bank_card",
    category: "privacy_leak",
    reason: "\u68C0\u6D4B\u5230\u7591\u4F3C\u94F6\u884C\u5361\u53F7\u7B49\u4E2A\u4EBA\u8D22\u52A1\u9690\u79C1\u4FE1\u606F\uFF0C\u8BF7\u5220\u9664\u540E\u518D\u63D0\u4EA4",
    normalizedPatterns: [
      /(?<!\d)(?:62\d{14,17}|4\d{15}|5[1-5]\d{14})(?!\d)/,
      /(?:银行卡|卡号|收款卡|储蓄卡|信用卡)[\s:：-]*\d{15,19}/
    ],
    compactPatterns: [/(?:银行卡|收款卡|储蓄卡|信用卡号?)\d{15,19}/]
  },
  // 2. 违法犯罪、暴恐、违禁敏感与恶意造谣
  {
    id: "illegal_terror_weapons",
    category: "illegal_politics",
    reason: "\u5185\u5BB9\u6D89\u53CA\u8FDD\u6CD5\u8FDD\u7981\u6216\u66B4\u529B\u5371\u9669\u4FE1\u606F\uFF0C\u5DF2\u88AB\u5B89\u5168\u7B56\u7565\u62E6\u622A",
    compactPatterns: [
      /暴恐|恐怖袭击|制造炸弹|炸药配方|自制雷管|枪支买卖|买卖枪支|出售枪支|卖仿真枪|管制刀具出售|雇凶|买凶|投毒配方|纵火教程/,
      /洗钱跑分|帮信罪|买卖银行卡|收购四件套|办假证|刻假章|卖假币|假发票代开|针孔偷拍|偷拍设备|窃听器出售/,
      /迷药出售|蒙汗药|听话水|乖乖水|失身水|迷魂药|催情春药|社工库|查开房记录|查个人定位|查户籍信息/,
      /法轮功|邪教组织|颠覆政权|推翻政府|分裂国家|煽动暴乱|煽动颠覆/
    ]
  },
  // 3. 色情低俗、裸聊、约炮、擦边引流
  {
    id: "porn_vulgar_explicit",
    category: "porn_vulgar",
    reason: "\u5185\u5BB9\u5305\u542B\u8272\u60C5\u4F4E\u4FD7\u6216\u4E0D\u5F53\u4EA4\u53CB\u5F15\u6D41\u4FE1\u606F\uFF0C\u8BF7\u4FDD\u6301\u793E\u533A\u6E05\u6717",
    compactPatterns: [
      /色情|涉黄|黄片|毛片|成人视频|成人网站|情色网站|淫秽视频|av女优|成人直播|午夜福利群|深夜福利群|看片加/,
      /裸聊|裸照出售|约炮|找炮友|一夜情约|招嫖|嫖娼|卖淫|援交|包养女大|兼职陪睡|上门服务女|同城约妹|线下空降|嫩模上门/,
      /福利姬|丝袜诱惑|露点视频|强奸视频|迷奸|偷拍裙底|恋童|幼女资源/
    ]
  },
  // 4. 赌博、毒品、诈骗、刷单、自残自杀诱导、暴力血腥
  {
    id: "gamble_drug_fraud_harm",
    category: "gamble_drug_harm",
    reason: "\u5185\u5BB9\u6D89\u53CA\u8D4C\u535A\u3001\u6BD2\u54C1\u3001\u8BC8\u9A97\u5237\u5355\u6216\u4F24\u5BB3\u8BF1\u5BFC\u4FE1\u606F\uFF0C\u5DF2\u88AB\u62E6\u622A",
    compactPatterns: [
      /网络赌博|网赌|博彩平台|线上博彩|赌球|赌马|六合彩|时时彩|百家乐|棋牌上下分|捕鱼上下分|澳门新葡京|皇冠现金网|威尼斯人线上|彩票计划群/,
      /冰毒|海洛因|可卡因|大麻叶子|摇头丸|氯胺酮|吸k粉|买k粉|麻古|笑气出售|依托咪酯|上头电子烟|贩毒|制毒|溜冰毒/,
      /刷单|兼职刷单|垫付返佣|杀猪盘|裸贷|套路贷|高利贷|信用卡套现|无视黑白户|贷款秒下款|日入过千|日赚千元|躺赚项目|资金盘|拉人头返利|合约带单|虚拟币带单/,
      /自杀教程|怎么自杀|教你自杀|割腕教程|跳楼攻略|烧炭自杀|约死群|相约自杀|鼓励自残|虐猫视频|虐狗视频|肢解血腥/
    ]
  },
  // 5. 严重侮辱谩骂、网暴人肉、人身攻击、恶意诅咒
  {
    id: "harassment_abuse",
    category: "harassment",
    reason: "\u8BF7\u53CB\u5584\u4EA4\u6D41\uFF0C\u5185\u5BB9\u5305\u542B\u4E25\u91CD\u4FAE\u8FB1\u3001\u6076\u610F\u8BC5\u5492\u6216\u7F51\u66B4\u4EBA\u8089\u4FE1\u606F",
    normalizedPatterns: [/(?<![a-z0-9])(?:cnm|nmsl|sb|tmd)(?![a-z0-9])/i],
    compactPatterns: [
      /傻逼|煞笔|沙比|傻b|草泥马|操你妈|肏你妈|操你全家|妈的逼|死妈|没妈玩意|杂种|畜生不如|狗娘养|贱人|贱货|婊子|骚货|荡妇/,
      /死全家|全家暴毙|祝你早死|怎么不去死|去死吧|原地去世|脑残玩意|智障东西/,
      /人肉搜索|开盒曝光|曝光他身份证|曝光她身份证|曝光手机号|曝光住址|一起网暴|网暴死/
    ]
  },
  // 6. 非法医疗承诺（严防误伤正常护肤与就医讨论）
  {
    id: "illegal_medical_claims",
    category: "illegal_medical",
    reason: "\u5185\u5BB9\u6D89\u5ACC\u975E\u6CD5\u533B\u7597\u627F\u8BFA\u6216\u8FDD\u89C4\u5904\u65B9/\u6CE8\u5C04\u5BFC\u6D41\uFF0C\u62A4\u80A4\u4EA4\u6D41\u8BF7\u52FF\u505A\u6CBB\u6108\u4FDD\u8BC1\u6216\u79C1\u552E\u836F\u54C1",
    compactPatterns: [
      /包治百病|包治一切|包治好|药到病除包好|保证治愈|承诺治愈|无效全额退款治|祖传秘方包治|宫廷秘方包治/,
      /(?:彻底|永久|一次|三天|七天|快速|百分百|100%)?根治(?:激素脸|银屑病|湿疹|白癜风|玫瑰痤疮|痘痘|痤疮|黄褐斑|皮炎)/,
      /(?:激素脸|银屑病|湿疹|白癜风|玫瑰痤疮).{0,6}(?:根治|包治|绝不复发|永不复发)/,
      /私卖处方药|偷卖处方药|无处方买药|免处方购药|代开处方|帮开处方|代购处方药|私发处方药/,
      /无证注射|私下打针|私人工作室打针|上门打水光|上门打针|自己在家打水光|自己打肉毒|自己打玻尿酸|私卖水光针|私卖肉毒|私卖玻尿酸|私卖溶脂针|私卖美白针/
    ]
  },
  // 7. 微商引流、代购返佣、联系方式导流、外链短链
  {
    id: "spam_ad_links",
    category: "spam_ad",
    reason: "\u793E\u533A\u7981\u6B62\u53D1\u5E03\u5916\u94FE\u3001\u77ED\u94FE\u6216\u5E7F\u544A\u5F15\u6D41\u7F51\u5740\uFF0C\u8BF7\u76F4\u63A5\u7528\u6587\u5B57\u5206\u4EAB\u62A4\u80A4\u7ECF\u9A8C",
    normalizedPatterns: [
      /https?:\/\/\S+/i,
      /(?<![a-z0-9])www\.[a-z0-9-]+\.[a-z]{2,}/i,
      /(?<![a-z0-9])(?:t\.cn|dwz\.cn|bit\.ly|tinyurl\.com|suo\.im|url\.cn|tb\.cn|u\.jd\.com|xhslink\.com|v\.douyin\.com|weixin\.qq\.com|qm\.qq\.com|jq\.qq\.com|mp\.weixin\.qq\.com)\b/i
    ]
  },
  {
    id: "spam_ad_phone",
    category: "spam_ad",
    reason: "\u4E3A\u9632\u6B62\u5E7F\u544A\u5F15\u6D41\u4E0E\u9690\u79C1\u6CC4\u9732\uFF0C\u8BF7\u52FF\u53D1\u5E03\u624B\u673A\u53F7\u7801",
    normalizedPatterns: [/(?<!\d)1[3-9]\d[\s\-.*_·•]?\d{4}[\s\-.*_·•]?\d{4}(?!\d)/],
    compactPatterns: [/(?<!\d)1[3-9]\d{9}(?!\d)/]
  },
  {
    id: "spam_ad_contact_promo",
    category: "spam_ad",
    reason: "\u793E\u533A\u4E25\u7981\u5FAE\u5546\u5E7F\u544A\u3001\u4EE3\u8D2D\u8FD4\u4F63\u6216\u5FAE\u4FE1/QQ/\u8FDB\u7FA4\u7B49\u7AD9\u5916\u8054\u7CFB\u65B9\u5F0F\u5BFC\u6D41",
    normalizedPatterns: [
      // Catch v.x / v*x / v x / vx with word boundaries so normal English words aren't hit
      /(?<![a-z])v[\s.*_\-·•/|+~]*x(?![a-z])/i,
      // Catch 加v / ➕v while explicitly NOT blocking vitamin terms like 叠加VA / 叠加VC / 叠加VE / 叠加VB5
      /(?:加|联系|私信|私聊|找我|戳我|扫我)\s*v(?![acebk](?:[^a-z0-9]|$))(?:[信号聊领买进群看:：\s]|[a-z0-9_-]{3,})/i,
      /(?<![a-z])(?:qq|q群|企鹅号|扣扣)[\s:：*._-]*[0-9]{5,12}/i
    ],
    compactPatterns: [
      /微信号|加微信|加薇|加威|薇信|威信|微信|v信|绿泡泡|加我v|加vx|私vx|vx号|联系vx|企鹅号|扣扣号|qq号|qq群|加qq|进q群|qq\d{5,12}|飞机号|电报群|纸飞机号/,
      /(?:加|联系|私信|私聊|找我|扫我)v(?![acebk](?:[^a-z0-9]|$))(?:[聊领买进群看]|[a-z0-9]{4,})/,
      /微商|诚招代理|招代理|一件代发|一手货源|源头厂家拿货|代购|返佣|内部优惠券|隐藏优惠券|薅羊毛群|拼团返现/,
      /扫码进群|扫二维码|二维码进群|加群领|进群免费领|进群领福利|私聊发价格|私信拿货|私信报价|评论区扣1领|戳主页加|看我主页加/,
      /小红书号|搜我小红书|主页小红书|加我小红书|抖音号引流|快手号引流|关注公众号领/
    ]
  }
];
function moderateText(input) {
  const { normalized, compact } = normalizeForModeration(input);
  if (!normalized && !compact) {
    return { allowed: true };
  }
  for (const rule of MODERATION_RULES) {
    if (rule.normalizedPatterns) {
      for (const re of rule.normalizedPatterns) {
        if (re.test(normalized)) {
          return {
            allowed: false,
            category: rule.category,
            reason: rule.reason,
            matchedRule: rule.id
          };
        }
      }
    }
    if (rule.compactPatterns) {
      for (const re of rule.compactPatterns) {
        if (re.test(compact)) {
          return {
            allowed: false,
            category: rule.category,
            reason: rule.reason,
            matchedRule: rule.id
          };
        }
      }
    }
  }
  return { allowed: true };
}
function moderateFields(fields) {
  for (const [field, value] of Object.entries(fields)) {
    if (!value) continue;
    const res = moderateText(value);
    if (!res.allowed) {
      return { ...res, field };
    }
  }
  const combined = Object.values(fields).map((v) => String(v ?? "").trim()).filter(Boolean).join(" ");
  if (combined) {
    const { normalized } = normalizeForModeration(combined);
    for (const rule of MODERATION_RULES) {
      if (rule.normalizedPatterns) {
        for (const re of rule.normalizedPatterns) {
          if (re.test(normalized)) {
            return {
              allowed: false,
              category: rule.category,
              reason: rule.reason,
              matchedRule: rule.id,
              field: "combined"
            };
          }
        }
      }
    }
  }
  return { allowed: true };
}

// dermlogic/server/api.ts
var config = { timeoutMs: 6e4 };
var TREEHOLE_BOARDS = ["vent", "help", "pitfall", "checkin", "picks"];
var TREEHOLE_DAILY_POST_LIMIT = 10;
var TREEHOLE_DAILY_REPLY_LIMIT = 30;
var TREEHOLE_POST_COOLDOWN_MS = 15e3;
var TREEHOLE_REPLY_COOLDOWN_MS = 8e3;
var TREEHOLE_DUP_WINDOW_MS = 10 * 60 * 1e3;
var REPORT_AUTO_HIDE_THRESHOLD = 3;
var VIDEO_CATEGORIES = [
  "ingredient-lab",
  "skincare-routine",
  "offline-salon",
  "derm-qa",
  "pitfall-review"
];
var VIDEO_MAX_BYTES = 26214400;
var VIDEO_DEFAULT_CHUNK_BYTES = 524288;
var VIDEO_MIN_CHUNK_BYTES = 16384;
var VIDEO_MAX_CHUNK_BYTES = 614400;
var VIDEO_MAX_STREAM_RANGE_BYTES = 1048576;
var VIDEO_ALLOWED_MIMES = ["video/mp4", "video/webm", "video/quicktime"];
var VIDEO_LIMITS = {
  maxBytes: VIDEO_MAX_BYTES,
  defaultChunkBytes: VIDEO_DEFAULT_CHUNK_BYTES,
  maxChunkBytes: VIDEO_MAX_CHUNK_BYTES,
  maxStreamRangeBytes: VIDEO_MAX_STREAM_RANGE_BYTES,
  allowedMimeTypes: [...VIDEO_ALLOWED_MIMES]
};
function sha256Hex(value) {
  return createHash("sha256").update(value).digest("hex");
}
function safeTokenEquals(a, b) {
  if (!a || !b) return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}
function getHeader(req, name) {
  const headers = req.headers;
  if (!headers) return "";
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return Array.isArray(v) ? String(v[0] ?? "") : String(v ?? "");
    }
  }
  return "";
}
function getQueryParam(req, key) {
  if (req.query && typeof req.query[key] === "string") {
    return req.query[key];
  }
  if (req.url) {
    try {
      const u = new URL(req.url, "http://localhost");
      return u.searchParams.get(key) ?? "";
    } catch {
      return "";
    }
  }
  return "";
}
function getClientHash(req) {
  const xff = getHeader(req, "x-forwarded-for").split(",")[0]?.trim() ?? "";
  const realIp = getHeader(req, "x-real-ip").trim();
  const ip = xff || realIp || "local";
  const ua = getHeader(req, "user-agent").trim().slice(0, 200);
  const clientId = getHeader(req, "x-client-id").trim().slice(0, 80);
  return sha256Hex(`${ip}|${ua}|${clientId}`);
}
function getBeijingDate(nowMs = Date.now()) {
  const bj = new Date(nowMs + 8 * 3600 * 1e3);
  return bj.toISOString().slice(0, 10);
}
function toBuffer(val) {
  if (Buffer.isBuffer(val)) return val;
  if (val instanceof Uint8Array) return Buffer.from(val.buffer, val.byteOffset, val.byteLength);
  if (val instanceof ArrayBuffer) return Buffer.from(val);
  if (typeof val === "string") return Buffer.from(val, "binary");
  return Buffer.alloc(0);
}
function dbGet(db, sql, params = []) {
  const rows = db.all(sql, params);
  return rows.length > 0 ? rows[0] : null;
}
function makeBinaryResponse(ctx, body, status, headers) {
  if (typeof ctx.raw === "function") {
    return ctx.raw(body, status, headers);
  }
  return new Response(new Uint8Array(body), { status, headers });
}
function isAdminAuthorized(ctx) {
  const configured = String(ctx.env?.ADMIN_MODERATION_TOKEN ?? "").trim();
  if (!configured) return false;
  const provided = getHeader(ctx.req, "x-admin-token").trim();
  return safeTokenEquals(provided, configured);
}
function logModeration(db, entry) {
  try {
    db.run(
      "INSERT INTO moderation_logs (source, action, category, rule, snippet, client_hash) VALUES (?, ?, ?, ?, ?, ?)",
      [
        entry.source.slice(0, 40),
        entry.action.slice(0, 40),
        (entry.category ?? "").slice(0, 40),
        (entry.rule ?? "").slice(0, 64),
        (entry.snippet ?? "").slice(0, 120),
        (entry.clientHash ?? "").slice(0, 64)
      ]
    );
  } catch {
  }
}
function makeShareCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const buf = randomBytes(6);
  let out = "";
  for (let i = 0; i < 6; i += 1) {
    out += chars[buf[i] % chars.length];
  }
  return out;
}
function makeSnapshotShortCode(db) {
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const candidate = `DL-${makeShareCode()}`;
    const existing = dbGet(db, "SELECT code FROM snapshots WHERE code = ?", [candidate]);
    if (!existing) return candidate;
  }
  return `DL-${makeShareCode()}`;
}
function parseSnapshotCodeInput(raw) {
  const upper = raw.trim().toUpperCase();
  const match = /^(?:DL[-_])?([A-Z0-9]{4,12})$/.exec(upper);
  if (!match) return null;
  const bare = match[1];
  return { withPrefix: `DL-${bare}`, bare };
}
function isValidBoard(board) {
  return TREEHOLE_BOARDS.includes(board);
}
function isValidVideoCategory(cat) {
  return VIDEO_CATEGORIES.includes(cat);
}
function isValidExternalVideoUrl(rawUrl) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return false;
  }
  if (u.protocol !== "https:") return false;
  const host = u.hostname.toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".local") || /^(127\.|10\.|192\.168\.|169\.254\.|0\.|\[::1\])/.test(host)) {
    return false;
  }
  if (host === "bilibili.com" || host.endsWith(".bilibili.com") || host === "b23.tv") {
    return true;
  }
  const pathLower = u.pathname.toLowerCase();
  if (pathLower.endsWith(".mp4") || pathLower.endsWith(".webm")) {
    return host.includes(".");
  }
  return false;
}
function hasValidVideoMagic(firstChunk, mimeType) {
  if (firstChunk.length < 12) return false;
  if (mimeType === "video/webm") {
    return firstChunk[0] === 26 && firstChunk[1] === 69 && firstChunk[2] === 223 && firstChunk[3] === 163;
  }
  if (mimeType === "video/mp4" || mimeType === "video/quicktime") {
    const head = firstChunk.subarray(0, Math.min(firstChunk.length, 64));
    return head.includes(Buffer.from("ftyp", "ascii"));
  }
  return false;
}
var schemaInitialized = false;
var TREEHOLE_SEED_POSTS = [
  {
    board: "help",
    nickname: "\u80A4\u7406\u503C\u73ED\u5BA4",
    skinTag: "\u5B98\u65B9\u516C\u7EA6",
    title: "\u62A4\u80A4\u6811\u6D1E\u6E05\u6717\u516C\u7EA6 \xB7 \u4E25\u7981\u4EFB\u4F55\u4E0D\u826F\u3001\u5F15\u6D41\u4E0E\u8FDD\u6CD5\u533B\u7597\u4FE1\u606F",
    content: "\u6B22\u8FCE\u6765\u5230\u62A4\u80A4\u6811\u6D1E\uFF01\u8FD9\u91CC\u53EA\u804A\u771F\u5B9E\u62A4\u80A4\u4F53\u9A8C\u3001\u6210\u5206\u529F\u8BFE\u3001\u8E29\u96F7\u590D\u76D8\u4E0E\u7CBE\u7B80\u6253\u5361\u3002\n\n\u4E3A\u4FDD\u62A4\u6BCF\u4E00\u4F4D\u666E\u901A\u7528\u6237\u7684\u9605\u8BFB\u4E0E\u4EA4\u6D41\u5B89\u5168\uFF0C\u793E\u533A\u5B9E\u884C\u81EA\u52A8\u5185\u5BB9\u5BA1\u6838\u4E0E\u4E3E\u62A5\u7194\u65AD\u673A\u5236\uFF1A\u4E25\u7981\u53D1\u5E03\u5FAE\u5546\u4EE3\u8D2D\u3001\u52A0\u5FAE\u4FE1/QQ/\u624B\u673A\u53F7/\u5916\u94FE\u5F15\u6D41\u3001\u6D89\u9EC4\u6D89\u8D4C\u8FDD\u6CD5\u5185\u5BB9\u3001\u4EBA\u8EAB\u653B\u51FB\u7F51\u66B4\u3001\u8EAB\u4EFD\u8BC1/\u94F6\u884C\u5361\u7B49\u9690\u79C1\u4FE1\u606F\uFF0C\u4EE5\u53CA\u300C\u5305\u6CBB\u767E\u75C5\u300D\u300C\u6839\u6CBB\u6FC0\u7D20\u8138\u300D\u300C\u79C1\u5356\u5904\u65B9\u836F/\u65E0\u8BC1\u6CE8\u5C04\u300D\u7B49\u975E\u6CD5\u533B\u7597\u627F\u8BFA\u3002\u5982\u53D1\u73B0\u4E0D\u5F53\u5185\u5BB9\uFF0C\u70B9\u51FB\u4E3E\u62A5\uFF0C\u6EE1 3 \u4F4D\u72EC\u7ACB\u7528\u6237\u4E3E\u62A5\u5C06\u81EA\u52A8\u9690\u85CF\u5904\u7406\u3002\u4E25\u91CD\u76AE\u80A4\u95EE\u9898\u8BF7\u52A1\u5FC5\u524D\u5F80\u6B63\u89C4\u533B\u9662\u76AE\u80A4\u79D1\u5C31\u8BCA\u3002",
    isPinned: true,
    likesCount: 0,
    replies: [
      {
        nickname: "\u80A4\u7406\u7F16\u8F91\u90E8",
        skinTag: "\u5FAA\u8BC1\u793A\u8303",
        content: "\u652F\u6301\u6E05\u6717\u516C\u7EA6\uFF01\u8FD9\u91CC\u575A\u6301\u96F6\u5546\u4E1A\u5E26\u8D27\u4E0E\u5BA2\u89C2\u5FAA\u8BC1\u8BA8\u8BBA\uFF0C\u6B22\u8FCE\u5927\u5BB6\u5206\u4EAB\u771F\u5B9E\u65E9\u665A\u642D\u914D\u4E0E\u8E29\u96F7\u590D\u76D8\u3002"
      }
    ]
  },
  {
    board: "vent",
    nickname: "\u71AC\u591C\u8D77\u75D8\u661F\u4EBA",
    skinTag: "\u7F16\u8F91\u90E8\u793A\u8303 \xB7 \u6CB9\u75D8\u808C",
    title: "\u6362\u5B63\u4E0B\u5DF4\u53CD\u590D\u957F\u95F7\u75D8\uFF0C\u8DDF\u98CE\u8FDE\u5237\u4E09\u5929\u9178\u76F4\u63A5\u523A\u75DB\u6CDB\u7EA2\uFF0C\u6765\u5410\u4E2A\u69FD",
    content: "\u672C\u6765\u53EA\u662F\u4E0B\u5DF4\u5192\u4E86\u4E24\u9897\u95ED\u53E3\uFF0C\u770B\u77ED\u89C6\u9891\u8BF4\u731B\u5237\u6C34\u6768\u9178\u80FD\u4E00\u591C\u6D88\u75D8\uFF0C\u7ED3\u679C\u8FDE\u7EED\u4E09\u5929\u53E0\u52A0\u679C\u9178\u9762\u819C\uFF0C\u4ECA\u5929\u6D17\u5B8C\u8138\u4E24\u988A\u53C8\u7EA2\u53C8\u70EB\uFF0C\u6D82\u666E\u901A\u4E73\u6DB2\u90FD\u523A\u75DB\u3002\u73B0\u5728\u5F7B\u5E95\u8001\u5B9E\u4E86\uFF0C\u51C6\u5907\u5168\u90E8\u731B\u836F\u505C\u6389\uFF0C\u53EA\u7528\u6E05\u6C34\u6D17\u8138+\u795E\u7ECF\u9170\u80FA\u4E73\u6DB2\u7A33\u4E24\u5468\uFF0C\u59D0\u59B9\u4EEC\u771F\u7684\u522B\u5B66\u6211\u6025\u529F\u8FD1\u5229\uFF01",
    likesCount: 0,
    replies: [
      {
        nickname: "\u80A4\u7406\u7F16\u8F91\u90E8",
        skinTag: "\u5FAA\u8BC1\u793A\u8303",
        content: "\u523A\u75DB\u6CDB\u7EA2\u671F\u8BF7\u5148\u628A\u9178\u7C7B\u548C\u6E05\u6D01\u6CE5\u819C\u5168\u90E8\u505C\u6389\uFF0C\u767D\u5929\u6253\u4F1E\u6234\u5E3D\u786C\u9632\u6652\uFF0C\u4E00\u822C\u6E29\u548C\u4FDD\u6E7F 7-14 \u5929\u53EF\u9010\u6B65\u7F13\u548C\uFF1B\u82E5\u51FA\u73B0\u6E17\u6DB2\u6C34\u80BF\u6216\u707C\u70ED\u6301\u7EED\u52A0\u91CD\uFF0C\u8BF7\u76F4\u63A5\u524D\u5F80\u6B63\u89C4\u533B\u9662\u76AE\u80A4\u79D1\u5C31\u8BCA\u3002"
      },
      {
        nickname: "\u80A4\u7406\u7F16\u8F91\u90E8",
        skinTag: "\u5FAA\u8BC1\u793A\u8303",
        content: "\u5237\u9178\u4E0E\u5916\u7528\u6D3B\u6027\u7269\u5747\u5EFA\u8BAE\u5148\u8033\u540E/\u5C0F\u9762\u79EF\u3001\u4F4E\u9891\u6B21\u5EFA\u7ACB\u8010\u53D7\uFF0C\u4E00\u5468 1-2 \u6B21\u8D77\u6B65\uFF0C\u5207\u52FF\u8FDE\u7EED\u591A\u665A\u9AD8\u6D53\u5EA6\u53E0\u52A0\u3002"
      }
    ]
  },
  {
    board: "help",
    nickname: "\u901A\u52E4\u5C0F\u767D\u5154",
    skinTag: "\u7F16\u8F91\u90E8\u793A\u8303 \xB7 \u6DF7\u5E72\u8F7B\u654F",
    title: "\u9884\u7B97 300 \u5DE6\u53F3\u60F3\u642D\u4E00\u5957\u6781\u7B80\u65E9\u665A\u62A4\u80A4\uFF0C\u65B0\u624B\u4E00\u5B9A\u8981\u4E70\u7CBE\u534E\u5417\uFF1F",
    content: "\u5E73\u65F6\u5728\u7A7A\u8C03\u623F\u529E\u516C\uFF0CT \u533A\u5348\u540E\u5FAE\u6CB9\u3001\u8138\u988A\u6362\u5B63\u4F1A\u8D77\u76AE\uFF0C\u76EE\u524D\u6BCF\u5929\u53EA\u6D82\u4E00\u74F6\u5927\u5B9D\u548C\u9632\u6652\u3002\u770B\u653B\u7565\u52A8\u4E0D\u52A8\u5C31\u662F\u6C34+\u808C\u5E95\u6DB2+\u4E24\u74F6\u7CBE\u534E+\u773C\u971C+\u9762\u971C\uFF0C\u94B1\u5305\u548C\u76AE\u80A4\u90FD\u5403\u4E0D\u6D88\u3002\u60F3\u95EE\u95EE\u5927\u5BB6\uFF1A\u5982\u679C\u53EA\u4FDD\u7559\u300C\u6E29\u548C\u6D01\u9762 + \u4FDD\u6E7F\u4FEE\u62A4\u4E73 + \u901A\u52E4\u9632\u6652\u300D\u4E09\u6B65\uFF0C\u4E0D\u4E70\u7CBE\u534E\u4F1A\u4E0D\u4F1A\u592A\u5355\u8584\uFF1F",
    likesCount: 0,
    replies: [
      {
        nickname: "\u80A4\u7406\u7F16\u8F91\u90E8",
        skinTag: "\u5FAA\u8BC1\u793A\u8303",
        content: "\u5B8C\u5168\u4E0D\u5355\u8584\uFF01\u6E05\u6D01\u3001\u4FDD\u6E7F\u3001\u9632\u6652\u5C31\u662F 80% \u7684\u5730\u57FA\u3002\u5148\u628A\u8FD9\u4E09\u6B65\u8DD1\u987A\u3001\u76AE\u80A4\u7A33\u5B9A\u4E0D\u6CDB\u7EA2\uFF0C\u540E\u7EED\u6709\u660E\u786E\u8FDB\u9636\u8BC9\u6C42\uFF08\u5982\u63D0\u4EAE\u6216\u6297\u8001\uFF09\u518D\u6309\u9700\u5F15\u5165\u5355\u74F6\u529F\u6548\u7CBE\u534E\u5373\u53EF\u3002"
      }
    ]
  },
  {
    board: "pitfall",
    nickname: "\u6210\u5206\u8868\u4FA6\u63A2",
    skinTag: "\u7F16\u8F91\u90E8\u793A\u8303 \xB7 \u4E2D\u6027\u808C",
    title: "\u5B9E\u6D4B\u907F\u5751\uFF1A\u9AD8\u6D53\u5EA6\u65E9C + \u6C34\u6768\u9178 + \u9AD8\u6D53\u5EA6A\u9187\u5343\u4E07\u522B\u540C\u665A\u786C\u53E0",
    content: "\u524D\u9635\u5B50\u4E3A\u4E86\u8FFD\u6C42\u300C\u4E00\u5468\u5AE9\u80A4\u300D\uFF0C\u665A\u4E0A\u6D17\u5B8C\u8138\u5148\u62CD 2% \u6C34\u6768\u9178\u68C9\u7247\uFF0C\u7B49\u4E94\u5206\u949F\u518D\u4E0A 0.3% \u89C6\u9EC4\u9187\uFF0C\u7ED3\u679C\u7B2C\u56DB\u5929\u9F3B\u7FFC\u8131\u76AE\u5361\u7C89\u4E25\u91CD\u3002\u67E5\u4E86\u80A4\u7406\u5DE5\u5177\u7BB1\u7684\u51B2\u7A81\u68C0\u6D4B\u624D\u660E\u767D\uFF1A\u9AD8\u6D53\u5EA6\u9178\u7C7B\u548C\u7EF4A\u884D\u751F\u7269\u53E0\u5728\u540C\u4E00\u665A\uFF0C\u53E0\u52A0\u523A\u6FC0\u8FDC\u5927\u4E8E\u6536\u76CA\u3002\u6539\u6210\u300C\u5468\u4E00\u56DB\u5237\u9178\u3001\u5468\u4E8C\u4E94\u4F4E\u6D53\u5EA6A\u9187\u3001\u5176\u4F59\u665A\u4E0A\u7EAF\u4FDD\u6E7F\u300D\u540E\uFF0C\u76AE\u80A4\u7ACB\u523B\u8212\u670D\u591A\u4E86\u3002",
    likesCount: 0,
    replies: [
      {
        nickname: "\u80A4\u7406\u7F16\u8F91\u90E8",
        skinTag: "\u5FAA\u8BC1\u793A\u8303",
        content: "\u5206\u665A\u4EA4\u66FF\uFF084 \u665A\u5468\u671F\u8F6E\u4F11\u601D\u8DEF\uFF09\u5BF9\u5927\u4F17\u5C4F\u969C\u53CB\u597D\u5F88\u591A\uFF0C\u76AE\u80A4\u7A33\u6001\u6C38\u8FDC\u4F18\u5148\u4E8E\u731B\u836F\u5806\u53E0\u3002"
      }
    ]
  },
  {
    board: "checkin",
    nickname: "\u65E9\u7761\u6253\u5361\u4E2D",
    skinTag: "\u7F16\u8F91\u90E8\u793A\u8303 \xB7 \u73AB\u7470\u503E\u5411\u654F\u808C",
    title: "\u7CBE\u7B80\u62A4\u80A4\u7B2C 21 \u5929\u6253\u5361\uFF1A\u505C\u6389 7 \u6B65\u53E0\u6D82\uFF0C\u4E24\u988A\u6F6E\u7EA2\u660E\u663E\u6DE1\u4E86",
    content: "\u4EE5\u524D\u6BCF\u5929\u5F80\u8138\u4E0A\u62B9\u4E03\u516B\u5C42\uFF0C\u8D8A\u8D35\u8D8A\u7231\u53E0\uFF0C\u7ED3\u679C\u4E00\u8FDB\u6696\u6C14\u623F\u8138\u5C31\u53D1\u70EB\u53D1\u7EA2\u3002\u8FD9\u4E09\u5468\u72E0\u5FC3\u628A\u74F6\u74F6\u7F50\u7F50\u6536\u8FDB\u62BD\u5C49\uFF1A\u65E9\u4E0A\u6E05\u6C34\u6D17\u8138+\u6E29\u548C\u4FEE\u62A4\u971C+\u9632\u6652\u4F1E\uFF0C\u665A\u4E0A\u6C28\u57FA\u9178\u6D01\u9762+\u540C\u4E00\u74F6\u4FEE\u62A4\u971C\uFF0C\u6BCF\u5929 11 \u70B9\u534A\u524D\u7761\u89C9\u3002\u4ECA\u5929\u7167\u955C\u5B50\u53D1\u73B0\u6CDB\u7EA2\u9762\u79EF\u5C0F\u4E86\u4E00\u5927\u534A\uFF0C\u539F\u6765\u76AE\u80A4\u6700\u9700\u8981\u7684\u662F\u5C11\u6298\u817E\uFF01",
    likesCount: 0,
    replies: [
      {
        nickname: "\u80A4\u7406\u7F16\u8F91\u90E8",
        skinTag: "\u5FAA\u8BC1\u793A\u8303",
        content: "\u89C4\u5F8B\u4F5C\u606F + \u6E29\u548C\u9002\u5EA6\u6E05\u6D01 + \u7CBE\u7B80\u751F\u7406\u8102\u8D28\u4FDD\u6E7F\u662F\u5C4F\u969C\u4FEE\u62A4\u6027\u4EF7\u6BD4\u6700\u9AD8\u7684\u57FA\u77F3\u3002"
      }
    ]
  },
  {
    board: "picks",
    nickname: "\u5E73\u4EF7\u7406\u6027\u6D3E",
    skinTag: "\u7F16\u8F91\u90E8\u793A\u8303 \xB7 \u6DF7\u6CB9\u76AE",
    title: "\u5206\u4EAB\u4E09\u4E2A\u4E0D\u6311\u54C1\u724C\u7684\u65E5\u5E38\u9009\u54C1\u601D\u8DEF\uFF1A\u770B\u61C2\u795E\u7ECF\u9170\u80FA\u3001B5 \u548C\u9632\u6652\u8D28\u5730",
    content: "\u4E0D\u63A8\u5177\u4F53\u724C\u5B50\uFF0C\u53EA\u5206\u4EAB\u6211\u81EA\u5DF1\u770B\u6210\u5206\u8868\u7B5B\u5E73\u4EF7\u597D\u7269\u7684\u4E09\u4E2A\u5C0F\u4E60\u60EF\uFF1A\n1. \u6362\u5B63\u5E72\u75D2\u6CDB\u7EA2\uFF0C\u4F18\u5148\u627E\u540C\u65F6\u542B\u795E\u7ECF\u9170\u80FA + \u80C6\u56FA\u9187/\u6E38\u79BB\u8102\u80AA\u9178\uFF08\u6216\u89D2\u9CA8\u70F7\uFF09\u7684\u4E73\u971C\uFF0C\u907F\u5F00\u9AD8\u9152\u7CBE\u6D53\u9999\u7CBE\uFF1B\n2. \u5237\u9178\u540E\u8212\u7F13\uFF0C\u6CDB\u9187\uFF08\u7EF4B5\uFF09+ \u79EF\u96EA\u8349\u63D0\u53D6\u7269\u7EC4\u5408\u5F88\u6E29\u548C\uFF0C\u4EF7\u683C\u901A\u5E38\u4E5F\u4E0D\u8D35\uFF1B\n3. \u901A\u52E4\u9632\u6652\u6015\u6413\u6CE5\uFF0C\u5148\u8BA9\u524D\u9762\u7684\u4FDD\u6E7F\u4E73\u5438\u6536 3 \u5206\u949F\uFF0C\u9632\u6652\u987A\u7740\u4E00\u4E2A\u65B9\u5411\u8F7B\u62CD\u6210\u819C\uFF0C\u6BD4\u6765\u56DE\u63C9\u6413\u670D\u5E16\u5F88\u591A\u3002",
    likesCount: 0,
    replies: [
      {
        nickname: "\u80A4\u7406\u7F16\u8F91\u90E8",
        skinTag: "\u5FAA\u8BC1\u793A\u8303",
        content: "\u6210\u819C\u5242\u8F83\u591A\u7684\u9632\u6652\u4E0E\u9AD8\u5206\u5B50\u589E\u7A20\u7CBE\u534E\u53E0\u52A0\u65F6\uFF0C\u7559\u51FA 2-3 \u5206\u949F\u6210\u819C\u95F4\u9694\u5E76\u5355\u5411\u8F7B\u62CD\u80FD\u663E\u8457\u51CF\u5C11\u6413\u6CE5\u3002"
      }
    ]
  }
];
function ensureSchema(db) {
  if (schemaInitialized) return;
  try {
    db.run("PRAGMA busy_timeout = 3000");
  } catch {
  }
  db.run(
    "CREATE TABLE IF NOT EXISTS myth_votes (myth_id TEXT PRIMARY KEY, votes INTEGER NOT NULL DEFAULT 0, updated_at TEXT DEFAULT CURRENT_TIMESTAMP)"
  );
  db.run(
    'CREATE TABLE IF NOT EXISTS shared_routines (code TEXT PRIMARY KEY, skin_type TEXT DEFAULT "", am_ids TEXT NOT NULL, pm_ids TEXT NOT NULL, note TEXT DEFAULT "", created_at TEXT DEFAULT CURRENT_TIMESTAMP)'
  );
  db.run(
    'CREATE TABLE IF NOT EXISTS topic_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, nickname TEXT NOT NULL, topic_type TEXT NOT NULL, content TEXT NOT NULL, skin_note TEXT DEFAULT "", created_at TEXT DEFAULT CURRENT_TIMESTAMP)'
  );
  db.run(`CREATE TABLE IF NOT EXISTS treehole_posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    board TEXT NOT NULL,
    nickname TEXT NOT NULL,
    skin_tag TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    content_hash TEXT NOT NULL DEFAULT '',
    is_pinned INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'published',
    likes_count INTEGER NOT NULL DEFAULT 0,
    reply_count INTEGER NOT NULL DEFAULT 0,
    report_count INTEGER NOT NULL DEFAULT 0,
    client_hash TEXT NOT NULL DEFAULT '',
    manage_token_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(
    "CREATE INDEX IF NOT EXISTS idx_treehole_posts_status_board ON treehole_posts(status, board, is_pinned DESC, id DESC)"
  );
  db.run(`CREATE TABLE IF NOT EXISTS treehole_replies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL,
    floor INTEGER NOT NULL,
    nickname TEXT NOT NULL,
    skin_tag TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    content_hash TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'published',
    report_count INTEGER NOT NULL DEFAULT 0,
    client_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(
    "CREATE INDEX IF NOT EXISTS idx_treehole_replies_post ON treehole_replies(post_id, status, floor ASC)"
  );
  db.run(`CREATE TABLE IF NOT EXISTS treehole_likes (
    post_id INTEGER NOT NULL,
    client_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (post_id, client_hash)
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS treehole_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL,
    target_id INTEGER NOT NULL,
    reporter_hash TEXT NOT NULL,
    reason TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(target_type, target_id, reporter_hash)
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS treehole_quota (
    client_hash TEXT NOT NULL,
    day TEXT NOT NULL,
    post_count INTEGER NOT NULL DEFAULT 0,
    reply_count INTEGER NOT NULL DEFAULT 0,
    last_post_ms INTEGER NOT NULL DEFAULT 0,
    last_reply_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (client_hash, day)
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS moderation_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    action TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    rule TEXT NOT NULL DEFAULT '',
    snippet TEXT NOT NULL DEFAULT '',
    client_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS video_uploads (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    speaker_name TEXT NOT NULL,
    city TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL,
    offline_event_tag TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    source_type TEXT NOT NULL DEFAULT 'upload',
    external_url TEXT NOT NULL DEFAULT '',
    filename TEXT NOT NULL DEFAULT '',
    mime_type TEXT NOT NULL DEFAULT 'video/mp4',
    total_bytes INTEGER NOT NULL DEFAULT 0,
    chunk_size INTEGER NOT NULL DEFAULT 524288,
    total_chunks INTEGER NOT NULL DEFAULT 0,
    received_chunks INTEGER NOT NULL DEFAULT 0,
    duration_sec INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'uploading',
    likes_count INTEGER NOT NULL DEFAULT 0,
    report_count INTEGER NOT NULL DEFAULT 0,
    upload_token_hash TEXT NOT NULL DEFAULT '',
    manage_token_hash TEXT NOT NULL DEFAULT '',
    client_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(
    "CREATE INDEX IF NOT EXISTS idx_video_uploads_status ON video_uploads(status, category, created_at DESC)"
  );
  db.run(`CREATE TABLE IF NOT EXISTS video_chunks (
    video_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    byte_length INTEGER NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (video_id, chunk_index)
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS video_likes (
    video_id TEXT NOT NULL,
    client_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (video_id, client_hash)
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS video_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    video_id TEXT NOT NULL,
    reporter_hash TEXT NOT NULL,
    reason TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(video_id, reporter_hash)
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS snapshots (
    code TEXT PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'passport',
    skin_type TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL,
    client_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS missing_queries (
    norm_query TEXT PRIMARY KEY,
    display_query TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS missing_query_votes (
    norm_query TEXT NOT NULL,
    client_hash TEXT NOT NULL,
    PRIMARY KEY (norm_query, client_hash)
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS ocr_cache (
    image_hash TEXT PRIMARY KEY,
    raw_inci TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS sync_vaults (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sync_key_prefix TEXT NOT NULL,
    sync_key_hash TEXT NOT NULL UNIQUE,
    oauth_sub TEXT UNIQUE,
    state_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run("CREATE INDEX IF NOT EXISTS idx_sync_vaults_prefix ON sync_vaults(sync_key_prefix)");
  db.run(`CREATE TABLE IF NOT EXISTS weekly_pk_votes (
    poll_id TEXT NOT NULL,
    client_hash TEXT NOT NULL,
    choice TEXT NOT NULL,
    skin_type TEXT NOT NULL DEFAULT '',
    tag TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (poll_id, client_hash)
  )`);
  db.run("CREATE INDEX IF NOT EXISTS idx_weekly_pk_poll_skin ON weekly_pk_votes(poll_id, skin_type)");
  db.run(`CREATE TABLE IF NOT EXISTS ai_usage_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_hash TEXT NOT NULL,
    vault_id INTEGER,
    mode TEXT NOT NULL,
    model TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'sso',
    chars_in INTEGER NOT NULL DEFAULT 0,
    chars_out INTEGER NOT NULL DEFAULT 0,
    estimated_tokens INTEGER NOT NULL DEFAULT 0,
    cost_x REAL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run("CREATE INDEX IF NOT EXISTS idx_ai_usage_logs_vault ON ai_usage_logs(vault_id, id DESC)");
  db.run("CREATE INDEX IF NOT EXISTS idx_ai_usage_logs_model ON ai_usage_logs(model)");
  db.run(`CREATE TABLE IF NOT EXISTS ai_consult_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vault_id INTEGER NOT NULL,
    mode TEXT NOT NULL,
    model TEXT NOT NULL,
    title TEXT NOT NULL,
    prompt TEXT NOT NULL,
    answer TEXT NOT NULL,
    reasoning TEXT NOT NULL DEFAULT '',
    skin_type TEXT NOT NULL DEFAULT '',
    chars_in INTEGER NOT NULL DEFAULT 0,
    chars_out INTEGER NOT NULL DEFAULT 0,
    estimated_tokens INTEGER NOT NULL DEFAULT 0,
    cost_x REAL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run("CREATE INDEX IF NOT EXISTS idx_ai_consult_notes_vault ON ai_consult_notes(vault_id, id DESC)");
  seedTreeholeIfEmpty(db);
  migrateSeedPostsDeFake(db);
  schemaInitialized = true;
}
function migrateSeedPostsDeFake(db) {
  db.run(
    `UPDATE treehole_posts
     SET likes_count = (
       SELECT COUNT(*) FROM treehole_likes WHERE treehole_likes.post_id = treehole_posts.id
     )
     WHERE client_hash = 'seed'`
  );
  db.run(
    `UPDATE treehole_posts
     SET skin_tag = CASE
       WHEN TRIM(skin_tag) = '' THEN '\u7F16\u8F91\u90E8\u793A\u8303'
       ELSE '\u7F16\u8F91\u90E8\u793A\u8303 \xB7 ' || skin_tag
     END
     WHERE client_hash = 'seed' AND is_pinned = 0 AND skin_tag NOT LIKE '%\u7F16\u8F91\u90E8\u793A\u8303%'`
  );
  db.run(
    `UPDATE treehole_replies
     SET nickname = '\u80A4\u7406\u7F16\u8F91\u90E8', skin_tag = '\u5FAA\u8BC1\u793A\u8303'
     WHERE client_hash = 'seed' AND (nickname != '\u80A4\u7406\u7F16\u8F91\u90E8' OR skin_tag != '\u5FAA\u8BC1\u793A\u8303')`
  );
}
function seedTreeholeIfEmpty(db) {
  const countRow = dbGet(db, "SELECT COUNT(*) AS cnt FROM treehole_posts");
  const count = Number(countRow?.cnt ?? 0);
  if (count > 0) return;
  for (const seed of TREEHOLE_SEED_POSTS) {
    const contentHash = sha256Hex(`${seed.board}|${seed.title}|${seed.content}`);
    const res = db.run(
      `INSERT INTO treehole_posts (
        board, nickname, skin_tag, title, content, content_hash,
        is_pinned, status, likes_count, reply_count, report_count, client_hash, manage_token_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'published', ?, ?, 0, 'seed', '')`,
      [
        seed.board,
        seed.nickname,
        seed.skinTag,
        seed.title,
        seed.content,
        contentHash,
        seed.isPinned ? 1 : 0,
        seed.likesCount,
        seed.replies.length
      ]
    );
    const postId = Number(res.lastInsertRowid);
    seed.replies.forEach((r, idx) => {
      db.run(
        `INSERT INTO treehole_replies (
          post_id, floor, nickname, skin_tag, content, content_hash, status, report_count, client_hash
        ) VALUES (?, ?, ?, ?, ?, ?, 'published', 0, 'seed')`,
        [postId, idx + 1, r.nickname, r.skinTag, r.content, sha256Hex(r.content)]
      );
    });
  }
}
function formatTreeholePost(row, likedSet) {
  const id = Number(row.id);
  return {
    id,
    board: String(row.board),
    nickname: String(row.nickname ?? ""),
    skinTag: String(row.skin_tag ?? ""),
    title: String(row.title ?? ""),
    content: String(row.content ?? ""),
    isPinned: Number(row.is_pinned ?? 0) === 1,
    likesCount: Number(row.likes_count ?? 0),
    replyCount: Number(row.reply_count ?? 0),
    reportCount: Number(row.report_count ?? 0),
    createdAt: String(row.created_at ?? ""),
    ...likedSet ? { liked: likedSet.has(id) } : {}
  };
}
function formatTreeholeReply(row) {
  return {
    id: Number(row.id),
    postId: Number(row.post_id),
    floor: Number(row.floor),
    nickname: String(row.nickname ?? ""),
    skinTag: String(row.skin_tag ?? ""),
    content: String(row.content ?? ""),
    createdAt: String(row.created_at ?? "")
  };
}
function formatVideoItem(row) {
  const id = String(row.id);
  const sourceType = row.source_type === "external" ? "external" : "upload";
  return {
    id,
    title: String(row.title ?? ""),
    speakerName: String(row.speaker_name ?? ""),
    city: String(row.city ?? ""),
    category: String(row.category),
    offlineEventTag: String(row.offline_event_tag ?? ""),
    description: String(row.description ?? ""),
    sourceType,
    streamUrl: sourceType === "upload" ? `/api/videos/${encodeURIComponent(id)}/stream` : "",
    externalUrl: String(row.external_url ?? ""),
    mimeType: String(row.mime_type ?? "video/mp4"),
    totalBytes: Number(row.total_bytes ?? 0),
    durationSec: Number(row.duration_sec ?? 0),
    likesCount: Number(row.likes_count ?? 0),
    createdAt: String(row.created_at ?? "")
  };
}
function getQuotaState(db, clientHash, nowMs = Date.now()) {
  const date = getBeijingDate(nowMs);
  const row = dbGet(
    db,
    "SELECT post_count, reply_count, last_post_ms, last_reply_ms FROM treehole_quota WHERE client_hash = ? AND day = ?",
    [clientHash, date]
  );
  const postUsed = Number(row?.post_count ?? 0);
  const replyUsed = Number(row?.reply_count ?? 0);
  return {
    quota: {
      date,
      postLimit: TREEHOLE_DAILY_POST_LIMIT,
      postUsed,
      postRemaining: Math.max(0, TREEHOLE_DAILY_POST_LIMIT - postUsed),
      replyLimit: TREEHOLE_DAILY_REPLY_LIMIT,
      replyUsed,
      replyRemaining: Math.max(0, TREEHOLE_DAILY_REPLY_LIMIT - replyUsed)
    },
    lastPostMs: Number(row?.last_post_ms ?? 0),
    lastReplyMs: Number(row?.last_reply_ms ?? 0)
  };
}
function bumpQuota(db, clientHash, kind, nowMs = Date.now()) {
  const date = getBeijingDate(nowMs);
  if (kind === "post") {
    db.run(
      `INSERT INTO treehole_quota (client_hash, day, post_count, reply_count, last_post_ms, last_reply_ms)
       VALUES (?, ?, 1, 0, ?, 0)
       ON CONFLICT(client_hash, day) DO UPDATE SET
         post_count = post_count + 1,
         last_post_ms = excluded.last_post_ms`,
      [clientHash, date, nowMs]
    );
  } else {
    db.run(
      `INSERT INTO treehole_quota (client_hash, day, post_count, reply_count, last_post_ms, last_reply_ms)
       VALUES (?, ?, 0, 1, 0, ?)
       ON CONFLICT(client_hash, day) DO UPDATE SET
         reply_count = reply_count + 1,
         last_reply_ms = excluded.last_reply_ms`,
      [clientHash, date, nowMs]
    );
  }
}
function parseRangeHeader(rangeHeader, totalBytes) {
  if (!rangeHeader) return null;
  const match = /^bytes=(\d*)-(\d*)$/i.exec(rangeHeader.trim());
  if (!match) return "invalid";
  const startStr = match[1];
  const endStr = match[2];
  if (!startStr && !endStr) return "invalid";
  let start = 0;
  let end = totalBytes - 1;
  if (!startStr) {
    const suffix = Number(endStr);
    if (!Number.isFinite(suffix) || suffix <= 0) return "invalid";
    start = Math.max(0, totalBytes - suffix);
    end = totalBytes - 1;
  } else {
    start = Number(startStr);
    if (!Number.isFinite(start) || start < 0 || start >= totalBytes) return "invalid";
    if (endStr) {
      end = Number(endStr);
      if (!Number.isFinite(end) || end < start) return "invalid";
      end = Math.min(end, totalBytes - 1);
    }
  }
  return { start, end };
}
var SNAPSHOT_MAX_BYTES = 16384;
var SYNC_STATE_MAX_BYTES = 65536;
var OCR_INCI_MAX_CHARS = 4e3;
var SNAPSHOT_KINDS = ["passport", "routine", "pk", "product"];
var OCR_SYSTEM_PROMPT = "\u4F60\u662F\u4E25\u8C28\u7684\u5316\u5986\u54C1\u5168\u6210\u5206\u8868\uFF08INCI\uFF09\u6587\u5B57\u63D0\u53D6\u5668\u3002\u53EA\u5141\u8BB8\u9010\u5B57\u63D0\u53D6\u56FE\u7247\u4E2D\u8089\u773C\u6E05\u6670\u53EF\u89C1\u7684\u5316\u5986\u54C1\u6210\u5206\u8868/\u914D\u6599\u8868\u6587\u672C\uFF08\u4FDD\u6301\u539F\u6709\u987A\u5E8F\uFF0C\u4EE5\u987F\u53F7\u6216\u9017\u53F7\u5206\u9694\uFF09\u3002\u4E25\u7981\u51ED\u5546\u54C1\u540D\u3001\u54C1\u724C\u5305\u88C5\u6216\u8BB0\u5FC6\u76F2\u731C\u3001\u8111\u8865\u6216\u7F16\u9020\u56FE\u7247\u4E2D\u672A\u62CD\u5230\u7684\u4EFB\u4F55\u6210\u5206\uFF1B\u4E25\u7981\u8F93\u51FA\u533B\u7597\u627F\u8BFA\u6216\u7597\u6548\u65AD\u8A00\u3002\u82E5\u56FE\u7247\u4E2D\u65E0\u6E05\u6670\u53EF\u89C1\u7684\u5316\u5986\u54C1\u914D\u6599\u8868\uFF0C\u4EC5\u8F93\u51FA\u7EAF\u6587\u672C NO_INCI\u3002";
function normalizeImageHash(raw) {
  const cleaned = String(raw ?? "").trim().toLowerCase();
  return /^[0-9a-f]{16,64}$/.test(cleaned) ? cleaned : null;
}
function extractBearerToken(req) {
  const auth = getHeader(req, "authorization").trim();
  const match = /^Bearer\s+([^\s]+)$/i.exec(auth);
  return match ? match[1].trim() : "";
}
function mintHighEntropySyncKey() {
  const syncKey = `dlsk_${randomBytes(32).toString("hex")}`;
  return {
    syncKey,
    syncKeyPrefix: syncKey.slice(0, 12),
    syncKeyHash: sha256Hex(syncKey)
  };
}
function verifySyncVaultByKey(db, rawKey) {
  const key = rawKey.trim();
  if (!key) {
    return { ok: false, status: 401, error: "\u7F3A\u5C11\u540C\u6B65\u51ED\u8BC1 x-sync-key" };
  }
  if (!/^dlsk_[0-9a-f]{32,96}$/i.test(key)) {
    return { ok: false, status: 403, error: "\u540C\u6B65\u5BC6\u94A5\u683C\u5F0F\u65E0\u6548" };
  }
  const normalizedKey = key.toLowerCase();
  const prefix = normalizedKey.slice(0, 12);
  const candidateHash = sha256Hex(normalizedKey);
  const candidates = db.all(
    "SELECT id, sync_key_prefix, sync_key_hash, oauth_sub, state_json, updated_at FROM sync_vaults WHERE sync_key_prefix = ?",
    [prefix]
  );
  for (const row of candidates) {
    const storedHash = String(row.sync_key_hash ?? "");
    if (safeTokenEquals(candidateHash, storedHash)) {
      return { ok: true, vault: row };
    }
  }
  return { ok: false, status: 403, error: "\u540C\u6B65\u5BC6\u94A5\u6821\u9A8C\u672A\u901A\u8FC7" };
}
async function verifyPlatformOauthSub(bearerToken) {
  if (!bearerToken) return null;
  try {
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), 8e3) : null;
    const res = await fetch("https://claudeai.chat/api/sites/oauth/userinfo", {
      method: "GET",
      headers: {
        Authorization: `Bearer ${bearerToken}`,
        Accept: "application/json"
      },
      ...controller ? { signal: controller.signal } : {}
    });
    if (timer) clearTimeout(timer);
    if (!res.ok) return null;
    const data = await res.json();
    const rawSub = data?.sub ?? data?.user?.sub;
    const sub = typeof rawSub === "string" ? rawSub.trim() : "";
    if (!sub || sub.length < 2 || sub.length > 128) return null;
    return sub;
  } catch {
    return null;
  }
}
var WEEKLY_PK_TOPICS = [
  {
    slug: "morning-cleanse",
    question: "\u6668\u95F4\u6E05\u6D01\u7AD9\u961F\uFF1A\u65E9\u4E0A\u8D77\u5E8A\u6D17\u8138\uFF0C\u4F60\u7AD9\u300C\u53EA\u7528\u6E05\u6C34\u300D\u8FD8\u662F\u300C\u6E29\u548C\u6D01\u9762\u300D\uFF1F",
    subtitle: "\u4E0D\u540C\u76AE\u8102\u5206\u6CCC\u91CF\u4E0E\u5C4F\u969C\u8010\u53D7\u5EA6\u4F53\u611F\u5DEE\u5F02\u5DE8\u5927\uFF0C1 \u79D2\u6295\u51FA\u4F60\u7684\u771F\u5B9E\u4E60\u60EF",
    optionA: {
      label: "A \xB7 \u6E05\u6C34\u6D17\u8138\u6D3E",
      desc: "\u4FDD\u7559\u6668\u95F4\u5929\u7136\u76AE\u8102\u819C\uFF0C\u5E72\u654F/\u6362\u5B63\u6CDB\u7EA2\u671F\u96F6\u7D27\u7EF7"
    },
    optionB: {
      label: "B \xB7 \u6E29\u548C\u6C28\u57FA\u9178\u6D01\u9762\u6D3E",
      desc: "\u6D17\u51C0\u591C\u95F4\u591A\u4F59\u6CB9\u8102\u4E0E\u6C27\u5316\u76AE\u8102\uFF0C\u540E\u7EED\u9632\u6652\u66F4\u670D\u5E16"
    },
    quickTags: ["\u6E29\u548C\u7A33", "\u4E0D\u6413\u6CE5", "\u4F1A\u56DE\u8D2D", "\u523A\u75DB\u62D4\u8349"]
  },
  {
    slug: "cycling-vs-daily",
    question: "\u665A\u95F4\u529F\u6548\u8282\u594F\uFF1A\u4F60\u66F4\u9002\u5E94\u300C4 \u665A\u5468\u671F\u8F6E\u4F11\u300D\u8FD8\u662F\u300C\u5355\u74F6\u4F4E\u6D53\u5EA6\u65E5\u7528\u300D\uFF1F",
    subtitle: "\u5237\u9178\u4E0E\u7EF4 A \u7684\u8010\u53D7\u5E73\u8861\u9898\uFF0C\u770B\u770B\u540C\u80A4\u8D28\u642D\u5B50\u600E\u4E48\u6392\u73ED\u6700\u7A33",
    optionA: {
      label: "A \xB7 4 \u665A\u5468\u671F\u8F6E\u4F11\u6D3E",
      desc: "\u7B2C1\u665A\u9178 \u2192 \u7B2C2\u665A\u7EF4A \u2192 \u7B2C3-4\u665A\u7EAF\u4FEE\u62A4\uFF0C\u7559\u8DB3\u7F13\u51B2\u671F"
    },
    optionB: {
      label: "B \xB7 \u5355\u74F6\u4F4E\u6D53\u5EA6\u7A33\u6001\u6D3E",
      desc: "\u53EA\u76EF\u51C6\u4E00\u74F6\u6838\u5FC3\u529F\u6548\u4F4E\u6D53\u5EA6\u6162\u517B\uFF0C\u7EDD\u4E0D\u540C\u671F\u5F00\u4E24\u74F6\u731B\u836F"
    },
    quickTags: ["\u6E29\u548C\u7A33", "\u4F1A\u56DE\u8D2D", "\u4E0D\u6413\u6CE5", "\u523A\u75DB\u62D4\u8349"]
  },
  {
    slug: "commute-sunscreen",
    question: "\u65E5\u5E38\u77ED\u9014\u901A\u52E4\u9632\u6652\uFF1A\u4F60\u7AD9\u300C\u786C\u9632\u6652\u4E3A\u4E3B\u300D\u8FD8\u662F\u300C\u6BCF\u5929\u5FC5\u6D82\u9632\u6652\u971C\u300D\uFF1F",
    subtitle: "\u9632\u5149\u8001\u5316\u4E0E\u51CF\u5C11\u95F7\u75D8\u6413\u6CE5\u7684\u771F\u5B9E\u53D6\u820D\uFF0C1 \u79D2\u770B\u540C\u80A4\u8D28\u6BD4\u4F8B",
    optionA: {
      label: "A \xB7 \u4F1E\u5E3D\u53E3\u7F69\u786C\u9632\u6652\u6D3E",
      desc: "\u96F6\u6210\u819C\u5242\u95F7\u75D8\u8D1F\u62C5\u3001\u665A\u4E0A\u514D\u7EA0\u7ED3\u5378\u5986\u6E05\u6D01\u529B\u5EA6"
    },
    optionB: {
      label: "B \xB7 \u8F7B\u91CF\u901A\u52E4\u9632\u6652\u971C\u6D3E",
      desc: "\u5730\u9762\u6563\u5C04\u7D2B\u5916\u7EBF\u4E5F\u80FD\u5747\u5300\u8986\u76D6\uFF0C\u9009\u5BF9\u8D28\u5730\u4E0D\u6CDB\u767D"
    },
    quickTags: ["\u4E0D\u6413\u6CE5", "\u6E29\u548C\u7A33", "\u4F1A\u56DE\u8D2D", "\u523A\u75DB\u62D4\u8349"]
  },
  {
    slug: "brightening-route",
    question: "\u65E5\u5E38\u6297\u6697\u6C89\u8DEF\u7EBF\uFF1A\u540C\u80A4\u8D28\u4E0B\u4F60\u66F4\u504F\u7231\u300C\u65E9 C \u6297\u6C27\u300D\u8FD8\u662F\u300C\u70DF\u9170\u80FA\u7A33\u6001\u300D\uFF1F",
    subtitle: "\u65E0\u9700\u6253\u5B57\uFF0C\u70B9\u9009\u5373\u770B\u4E0E\u4F60\u540C\u5DF4\u66FC\u5206\u578B\u7684\u771F\u5B9E\u7AD9\u961F\u7ED3\u679C",
    optionA: {
      label: "A \xB7 \u65E9\u95F4\u7EF4 C \u6297\u6C27\u6D3E",
      desc: "\u65E5\u95F4\u62B5\u5FA1\u81EA\u7531\u57FA\u6C27\u5316\u6697\u6C89\uFF0C\u642D\u914D\u9632\u6652\u534F\u540C\u589E\u6548"
    },
    optionB: {
      label: "B \xB7 \u70DF\u9170\u80FA\u591A\u9762\u624B\u6D3E",
      desc: "\u517C\u987E\u63A7\u6CB9\u3001\u51CF\u5C11\u8272\u7D20\u8F6C\u8FD0\u4E0E\u795E\u7ECF\u9170\u80FA\u5408\u6210\uFF0C\u4FDD\u5B58\u7701\u5FC3"
    },
    quickTags: ["\u6E29\u548C\u7A33", "\u4F1A\u56DE\u8D2D", "\u4E0D\u6413\u6CE5", "\u523A\u75DB\u62D4\u8349"]
  }
];
function getBeijingWeekContext(nowMs = Date.now()) {
  const bj = new Date(nowMs + 8 * 3600 * 1e3);
  const year = bj.getUTCFullYear();
  const startOfYear = Date.UTC(year, 0, 1);
  const dayOfYear = Math.floor((bj.getTime() - startOfYear) / 864e5) + 1;
  const weekNo = Math.max(1, Math.ceil(dayOfYear / 7));
  const topic = WEEKLY_PK_TOPICS[(weekNo - 1) % WEEKLY_PK_TOPICS.length];
  return {
    year,
    weekNo,
    weekLabel: `${year} \u7B2C ${weekNo} \u5468 \xB7 \u540C\u80A4\u8D28\u62A4\u80A4\u4E89\u8BAE\u7AD9\u961F`,
    defaultTopic: topic
  };
}
function resolveWeeklyPkPollMeta(requestedPollId) {
  const ctx = getBeijingWeekContext();
  const defaultPollId = `pk-${ctx.year}w${String(ctx.weekNo).padStart(2, "0")}-${ctx.defaultTopic.slug}`;
  const cleanId = String(requestedPollId ?? "").trim();
  if (cleanId) {
    const matched = WEEKLY_PK_TOPICS.find((t) => cleanId.endsWith(t.slug) || cleanId === t.slug);
    if (matched) {
      return {
        pollId: cleanId.slice(0, 64),
        weekLabel: ctx.weekLabel,
        topic: matched
      };
    }
  }
  return {
    pollId: defaultPollId,
    weekLabel: ctx.weekLabel,
    topic: ctx.defaultTopic
  };
}
function buildWeeklyPkPollDto(db, meta, clientHash, requestedSkinCode) {
  const totalRows = db.all(
    "SELECT choice, COUNT(*) AS cnt FROM weekly_pk_votes WHERE poll_id = ? GROUP BY choice",
    [meta.pollId]
  );
  let totalA = 0;
  let totalB = 0;
  for (const r of totalRows) {
    if (r.choice === "a") totalA = Number(r.cnt ?? 0);
    else if (r.choice === "b") totalB = Number(r.cnt ?? 0);
  }
  const userRow = dbGet(
    db,
    "SELECT choice, skin_type, tag FROM weekly_pk_votes WHERE poll_id = ? AND client_hash = ?",
    [meta.pollId, clientHash]
  );
  const userChoice = userRow?.choice === "a" || userRow?.choice === "b" ? userRow.choice : null;
  const userTag = userRow?.tag ? String(userRow.tag) : void 0;
  const effectiveSkin = (requestedSkinCode || (userRow?.skin_type ? String(userRow.skin_type) : "")).trim().toUpperCase().slice(0, 16);
  let sameSkinA = 0;
  let sameSkinB = 0;
  if (effectiveSkin) {
    const skinRows = db.all(
      "SELECT choice, COUNT(*) AS cnt FROM weekly_pk_votes WHERE poll_id = ? AND UPPER(skin_type) = ? GROUP BY choice",
      [meta.pollId, effectiveSkin]
    );
    for (const r of skinRows) {
      if (r.choice === "a") sameSkinA = Number(r.cnt ?? 0);
      else if (r.choice === "b") sameSkinB = Number(r.cnt ?? 0);
    }
  }
  const tagRows = db.all(
    "SELECT tag, COUNT(*) AS cnt FROM weekly_pk_votes WHERE poll_id = ? AND tag != '' GROUP BY tag ORDER BY cnt DESC, tag ASC LIMIT 6",
    [meta.pollId]
  );
  const topTags = tagRows.map((r) => ({
    tag: String(r.tag ?? ""),
    count: Number(r.cnt ?? 0)
  }));
  return {
    pollId: meta.pollId,
    weekLabel: meta.weekLabel,
    question: meta.topic.question,
    subtitle: meta.topic.subtitle,
    optionA: meta.topic.optionA,
    optionB: meta.topic.optionB,
    quickTags: meta.topic.quickTags,
    totalA,
    totalB,
    ...effectiveSkin ? { sameSkinCode: effectiveSkin } : {},
    sameSkinA,
    sameSkinB,
    userChoice,
    ...userTag ? { userTag } : {},
    topTags
  };
}
var UPSTREAM_MODELS_URL = "https://claudeai.chat/api/models";
var MODELS_CACHE_TTL_MS = 10 * 60 * 1e3;
var MODELS_FETCH_TIMEOUT_MS = 6e3;
var MODEL_FAMILY_ORDER = ["DeepSeek", "GPT", "Gemini", "Kimi", "\u5176\u4ED6"];
var AI_NOTE_MAX_BYTES = 32 * 1024;
var AI_NOTES_MAX_PER_VAULT = 50;
var KNOWN_MODEL_SKINCARE_DESCS = {
  "deepseek-v4-flash": "DeepSeek 1M \u4E0A\u4E0B\u6587 \xB7 \u9AD8\u6027\u4EF7\u6BD4\u6210\u5206\u89E3\u6790",
  "gpt-6-luna": "GPT \u8F7B\u91CF\u9AD8\u901F \xB7 \u65E5\u5E38\u62A4\u80A4\u5FEB\u95EE\u5FEB\u7B54",
  "gpt-6-luna-1m": "GPT \u8F7B\u91CF 1M \xB7 \u957F\u6210\u5206\u8868\u6279\u9605\u7701\u6D41",
  "gpt-6.2-sol": "GPT \u5747\u8861\u63A8\u7406 \xB7 \u65E9\u665A\u642D\u5B50\u4E0E\u914D\u4F0D\u5206\u6790",
  "gpt-6.2-sol-1m": "GPT \u5747\u8861 1M \xB7 \u591A\u54C1\u53E0\u6D82\u5168\u666F\u6392\u73ED",
  "gpt-6.2-astra": "GPT \u65D7\u8230\u6DF1\u7814 \xB7 \u590D\u6742\u914D\u65B9\u4E0E\u654F\u808C\u590D\u76D8",
  "gpt-6.2-astra-1m": "GPT \u65D7\u8230 1M \xB7 \u957F\u5468\u671F\u80A4\u7406\u65B9\u6848\u63A8\u6F14",
  "antigravity-gemini-4-hydrogen": "Gemini 1M \u5747\u8861 \xB7 \u5FAA\u8BC1\u62A4\u80A4\u6E29\u548C\u63A8\u6F14",
  "antigravity-gemini-4-carbon": "Gemini 1M \u8FDB\u9636 \xB7 \u53CC\u54C1 PK \u4E0E\u51B2\u7A81\u8BCA\u65AD",
  "antigravity-gemini-4-neon": "Gemini 1M \u65D7\u8230 \xB7 \u591A\u7EF4\u6210\u5206\u673A\u7406\u6DF1\u7814",
  "k3-256k": "Kimi 256K \u957F\u6587 \xB7 \u8BE6\u5C3D\u6210\u5206\u62A5\u544A\u4E0E\u8F9F\u8C23",
  "k3.1-pro": "Kimi 512K \u4E13\u4E1A \xB7 \u957F\u7A0B\u62A4\u80A4\u65B9\u6848\u68B3\u7406",
  "kimi-k3": "Kimi 512K \u65D7\u8230 \xB7 \u5168\u7EF4\u5FAA\u8BC1\u6DF1\u5EA6\u987E\u95EE"
};
var FALLBACK_PLATFORM_MODELS = [
  {
    id: "deepseek-v4-flash",
    label: "DeepSeek V4.1 Flash (1M)",
    rawName: "DeepSeek V4.1 Flash (1M)",
    family: "DeepSeek",
    provider: "opencodego",
    contextWindow: 1e6,
    costX: 0.5,
    tier: "budget",
    desc: KNOWN_MODEL_SKINCARE_DESCS["deepseek-v4-flash"]
  },
  {
    id: "gpt-6-luna",
    label: "GPT-6-Luna",
    rawName: "GPT-6-Luna",
    family: "GPT",
    provider: "codex",
    contextWindow: null,
    costX: 0.2,
    tier: "budget",
    desc: KNOWN_MODEL_SKINCARE_DESCS["gpt-6-luna"]
  },
  {
    id: "gpt-6-luna-1m",
    label: "GPT-6-Luna (1M)",
    rawName: "GPT-6-Luna",
    family: "GPT",
    provider: "codex",
    contextWindow: 1e6,
    costX: 0.2,
    tier: "budget",
    desc: KNOWN_MODEL_SKINCARE_DESCS["gpt-6-luna-1m"]
  },
  {
    id: "gpt-6.2-sol",
    label: "GPT-6.2-Sol",
    rawName: "GPT-6.2-Sol",
    family: "GPT",
    provider: "codex",
    contextWindow: null,
    costX: 0.5,
    tier: "budget",
    desc: KNOWN_MODEL_SKINCARE_DESCS["gpt-6.2-sol"]
  },
  {
    id: "gpt-6.2-sol-1m",
    label: "GPT-6.2-Sol (1M)",
    rawName: "GPT-6.2-Sol",
    family: "GPT",
    provider: "codex",
    contextWindow: 1e6,
    costX: 0.8,
    tier: "balanced",
    desc: KNOWN_MODEL_SKINCARE_DESCS["gpt-6.2-sol-1m"]
  },
  {
    id: "gpt-6.2-astra",
    label: "GPT-6.2-Astra",
    rawName: "GPT-6.2-Astra",
    family: "GPT",
    provider: "codex",
    contextWindow: null,
    costX: 4.1,
    tier: "flagship",
    desc: KNOWN_MODEL_SKINCARE_DESCS["gpt-6.2-astra"]
  },
  {
    id: "gpt-6.2-astra-1m",
    label: "GPT-6.2-Astra (1M)",
    rawName: "GPT-6.2-Astra",
    family: "GPT",
    provider: "codex",
    contextWindow: 1e6,
    costX: 6.1,
    tier: "flagship",
    desc: KNOWN_MODEL_SKINCARE_DESCS["gpt-6.2-astra-1m"]
  },
  {
    id: "antigravity-gemini-4-hydrogen",
    label: "Gemini 4 Hydrogen",
    rawName: "Gemini 4 Hydrogen (Antigravity)",
    family: "Gemini",
    provider: "antigravity",
    contextWindow: 1048576,
    costX: 1.4,
    tier: "balanced",
    desc: KNOWN_MODEL_SKINCARE_DESCS["antigravity-gemini-4-hydrogen"]
  },
  {
    id: "antigravity-gemini-4-carbon",
    label: "Gemini 4 Carbon",
    rawName: "Gemini 4 Carbon (Antigravity)",
    family: "Gemini",
    provider: "antigravity",
    contextWindow: 1048576,
    costX: 1.8,
    tier: "balanced",
    desc: KNOWN_MODEL_SKINCARE_DESCS["antigravity-gemini-4-carbon"]
  },
  {
    id: "antigravity-gemini-4-neon",
    label: "Gemini 4 Neon",
    rawName: "Gemini 4 Neon (Antigravity)",
    family: "Gemini",
    provider: "antigravity",
    contextWindow: 1048576,
    costX: 2.7,
    tier: "flagship",
    desc: KNOWN_MODEL_SKINCARE_DESCS["antigravity-gemini-4-neon"]
  },
  {
    id: "k3-256k",
    label: "Kimi K3 256K",
    rawName: "Kimi K3 256K",
    family: "Kimi",
    provider: "moonshot",
    contextWindow: 262144,
    costX: 4.1,
    tier: "flagship",
    desc: KNOWN_MODEL_SKINCARE_DESCS["k3-256k"]
  },
  {
    id: "k3.1-pro",
    label: "Kimi K3.1 Pro",
    rawName: "Kimi K3.1 Pro",
    family: "Kimi",
    provider: "moonshot",
    contextWindow: 512e3,
    costX: 4.1,
    tier: "flagship",
    desc: KNOWN_MODEL_SKINCARE_DESCS["k3.1-pro"]
  },
  {
    id: "kimi-k3",
    label: "Kimi K3",
    rawName: "Kimi K3",
    family: "Kimi",
    provider: "moonshot",
    contextWindow: 512e3,
    costX: 6.1,
    tier: "flagship",
    desc: KNOWN_MODEL_SKINCARE_DESCS["kimi-k3"]
  }
];
var platformModelsCache = {
  models: null,
  syncedAt: null,
  expiresAt: 0
};
function inferModelFamily(raw) {
  const id = String(raw.id ?? "").toLowerCase();
  const provider = String(raw.provider_id ?? raw.provider ?? "").toLowerCase();
  const name = String(raw.display_name ?? raw.rawName ?? raw.name ?? "").toLowerCase();
  if (id.includes("deepseek") || name.includes("deepseek") || provider.includes("deepseek")) {
    return "DeepSeek";
  }
  if (id.includes("gpt") || name.includes("gpt") || provider === "codex" || provider === "openai") {
    return "GPT";
  }
  if (id.includes("gemini") || name.includes("gemini")) {
    return "Gemini";
  }
  if (id.includes("kimi") || /^k\d/i.test(id) || name.includes("kimi") || provider === "moonshot") {
    return "Kimi";
  }
  return "\u5176\u4ED6";
}
function inferModelTier(costX) {
  if (typeof costX !== "number" || !Number.isFinite(costX)) return "balanced";
  if (costX <= 0.5) return "budget";
  if (costX <= 2) return "balanced";
  return "flagship";
}
function formatModelLabel(id, rawName) {
  const baseName = String(rawName || id || "").trim().replace(/\s*\(Antigravity\)\s*$/i, "").trim();
  const label = baseName || String(id || "").trim();
  if (/-1m$/i.test(id) && !/1m\b/i.test(label) && !/\(1m\)/i.test(label)) {
    return `${label} (1M)`;
  }
  return label;
}
function inferSkincareModelDesc(id, family, tier, contextWindow) {
  const known = KNOWN_MODEL_SKINCARE_DESCS[id];
  if (known) return known;
  const tierLabel = tier === "budget" ? "\u8F7B\u91CF\u7701\u6D41" : tier === "flagship" ? "\u65D7\u8230\u6DF1\u7814" : "\u5747\u8861\u63A8\u7406";
  const ctxLabel = contextWindow && contextWindow >= 1e6 ? " 1M" : contextWindow && contextWindow >= 1e5 ? ` ${Math.round(contextWindow / 1024)}K` : "";
  return `${family}${ctxLabel} \xB7 ${tierLabel}\u5FAA\u8BC1\u80A4\u7406\u63A8\u6F14`;
}
function normalizeUpstreamModels(rawList) {
  if (!Array.isArray(rawList)) return [];
  const seen = /* @__PURE__ */ new Set();
  const normalized = [];
  for (const item of rawList) {
    if (!item || typeof item !== "object") continue;
    const raw = item;
    const id = String(raw.id ?? "").trim();
    if (!id || seen.has(id)) continue;
    const rawName = String(raw.display_name ?? raw.rawName ?? raw.name ?? raw.label ?? id).trim();
    if (/orchestrator/i.test(id) || /orchestrator/i.test(rawName)) {
      continue;
    }
    seen.add(id);
    const rawCost = raw.cost_x !== void 0 && raw.cost_x !== null && raw.cost_x !== "" ? Number(raw.cost_x) : raw.costX !== void 0 && raw.costX !== null && raw.costX !== "" ? Number(raw.costX) : NaN;
    const costX = Number.isFinite(rawCost) ? rawCost : null;
    const rawCtx = raw.context_window !== void 0 && raw.context_window !== null && raw.context_window !== "" ? Number(raw.context_window) : raw.contextWindow !== void 0 && raw.contextWindow !== null && raw.contextWindow !== "" ? Number(raw.contextWindow) : NaN;
    const contextWindow = Number.isFinite(rawCtx) && rawCtx > 0 ? Math.round(rawCtx) : null;
    const family = inferModelFamily(raw);
    const tier = inferModelTier(costX);
    normalized.push({
      id,
      label: formatModelLabel(id, rawName),
      rawName,
      family,
      provider: String(raw.provider_id ?? raw.provider ?? "").trim(),
      contextWindow,
      costX,
      tier,
      desc: inferSkincareModelDesc(id, family, tier, contextWindow)
    });
  }
  normalized.sort((a, b) => {
    const fa = MODEL_FAMILY_ORDER.indexOf(a.family);
    const fb = MODEL_FAMILY_ORDER.indexOf(b.family);
    const famDiff = (fa === -1 ? 99 : fa) - (fb === -1 ? 99 : fb);
    if (famDiff !== 0) return famDiff;
    const ca = typeof a.costX === "number" ? a.costX : Infinity;
    const cb = typeof b.costX === "number" ? b.costX : Infinity;
    if (ca !== cb) return ca - cb;
    return a.id.localeCompare(b.id);
  });
  return normalized;
}
async function fetchPlatformModelsPayload({
  forceRefresh = false
} = {}) {
  const now = Date.now();
  if (!forceRefresh && Array.isArray(platformModelsCache.models) && platformModelsCache.models.length > 0 && now < platformModelsCache.expiresAt) {
    return {
      ok: true,
      models: platformModelsCache.models.map((m) => ({ ...m })),
      source: "cache",
      syncedAt: platformModelsCache.syncedAt ?? (/* @__PURE__ */ new Date()).toISOString()
    };
  }
  const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), MODELS_FETCH_TIMEOUT_MS) : null;
  try {
    const res = await fetch(UPSTREAM_MODELS_URL, {
      method: "GET",
      headers: { Accept: "application/json" },
      ...controller ? { signal: controller.signal } : {}
    });
    if (!res.ok) {
      throw new Error(`Upstream HTTP ${res.status}`);
    }
    const data = await res.json();
    const rawList = Array.isArray(data) ? data : Array.isArray(data?.models) ? data.models : Array.isArray(data?.data) ? data.data : [];
    const models = normalizeUpstreamModels(rawList);
    if (models.length === 0) {
      throw new Error("Upstream returned empty model catalog");
    }
    const syncedAt = (/* @__PURE__ */ new Date()).toISOString();
    platformModelsCache = {
      models,
      syncedAt,
      expiresAt: Date.now() + MODELS_CACHE_TTL_MS
    };
    return {
      ok: true,
      models: models.map((m) => ({ ...m })),
      source: "live",
      syncedAt
    };
  } catch {
    if (Array.isArray(platformModelsCache.models) && platformModelsCache.models.length > 0) {
      return {
        ok: true,
        models: platformModelsCache.models.map((m) => ({ ...m })),
        source: "cache",
        syncedAt: platformModelsCache.syncedAt ?? (/* @__PURE__ */ new Date()).toISOString()
      };
    }
    return {
      ok: true,
      models: FALLBACK_PLATFORM_MODELS.map((m) => ({ ...m })),
      source: "fallback",
      syncedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}
function parseNonNegativeInt(raw, fallback, max = 1e7) {
  if (raw === void 0 || raw === null || raw === "") {
    return { ok: true, value: fallback };
  }
  if (typeof raw === "boolean") return { ok: false };
  const n = Number(raw);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < 0) {
    return { ok: false };
  }
  return { ok: true, value: Math.min(n, max) };
}
function parseOptionalCostX(raw) {
  if (raw === void 0 || raw === null || raw === "") return null;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : null;
}
function normalizeAiMode(raw) {
  const cleaned = sanitizeDisplayText(String(raw ?? "formula"), 32).toLowerCase();
  return cleaned || "formula";
}
function formatAiConsultNote(row) {
  return {
    id: Number(row.id),
    mode: String(row.mode ?? "formula"),
    model: String(row.model ?? ""),
    title: String(row.title ?? ""),
    prompt: String(row.prompt ?? ""),
    answer: String(row.answer ?? ""),
    reasoning: String(row.reasoning ?? ""),
    skinType: String(row.skin_type ?? ""),
    charsIn: Number(row.chars_in ?? 0),
    charsOut: Number(row.chars_out ?? 0),
    estimatedTokens: Number(row.estimated_tokens ?? 0),
    costX: parseOptionalCostX(row.cost_x),
    createdAt: String(row.created_at ?? "")
  };
}
async function handler(ctx) {
  const { req, db, json } = ctx;
  const method = String(req.method || "GET").toUpperCase();
  const pathname = String(req.pathname || "/");
  try {
    ensureSchema(db);
    if (pathname === "/api/health" && (method === "GET" || method === "HEAD")) {
      const aiRow = dbGet(db, "SELECT COUNT(*) AS cnt FROM ai_usage_logs");
      const aiCalls = Number(aiRow?.cnt ?? 0);
      const payload = {
        ok: true,
        slug: ctx.site.slug,
        revision: ctx.site.revision,
        version: "3.6.0",
        aiCalls,
        capabilities: {
          treehole: true,
          videoUpload: true,
          moderation: true,
          snapshots: true,
          wishes: true,
          ocrCache: true,
          syncVault: true,
          weeklyPk: true,
          aiModels: true,
          aiNotes: true
        }
      };
      if (method === "HEAD") {
        return makeBinaryResponse(ctx, Buffer.alloc(0), 200, {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Length": String(Buffer.byteLength(JSON.stringify(payload)))
        });
      }
      return json(payload);
    }
    if (pathname === "/api/bootstrap" && method === "GET") {
      const voteRows = db.all("SELECT myth_id, votes FROM myth_votes");
      const counts = {};
      for (const row of voteRows) {
        counts[String(row.myth_id)] = Number(row.votes ?? 0);
      }
      const items = db.all(
        "SELECT id, nickname, topic_type, content, skin_note, created_at FROM topic_requests ORDER BY id DESC LIMIT 12"
      );
      return json({ ok: true, counts, items });
    }
    if (pathname === "/api/myths/votes" && method === "GET") {
      const rows = db.all("SELECT myth_id, votes FROM myth_votes");
      const counts = {};
      for (const row of rows) {
        counts[String(row.myth_id)] = Number(row.votes ?? 0);
      }
      return json({ ok: true, counts });
    }
    if (pathname === "/api/myths/vote" && method === "POST") {
      const body = req.json() ?? {};
      const mythId = String(body.mythId ?? "").trim().slice(0, 64);
      if (!/^[a-z0-9-]+$/i.test(mythId)) {
        return json({ ok: false, error: "\u65E0\u6548\u7684\u79D1\u666E\u6761\u76EE\u7F16\u53F7" }, 400);
      }
      db.run(
        "INSERT INTO myth_votes (myth_id, votes, updated_at) VALUES (?, 1, CURRENT_TIMESTAMP) ON CONFLICT(myth_id) DO UPDATE SET votes = votes + 1, updated_at = CURRENT_TIMESTAMP",
        [mythId]
      );
      const rows = db.all("SELECT votes FROM myth_votes WHERE myth_id = ?", [mythId]);
      const votes = rows[0] ? Number(rows[0].votes ?? 1) : 1;
      return json({ ok: true, mythId, votes });
    }
    if (pathname === "/api/routines" && method === "POST") {
      const body = req.json() ?? {};
      const amIds = Array.isArray(body.amIds) ? body.amIds.map((x) => String(x).slice(0, 48)).slice(0, 12) : [];
      const pmIds = Array.isArray(body.pmIds) ? body.pmIds.map((x) => String(x).slice(0, 48)).slice(0, 12) : [];
      if (amIds.length === 0 && pmIds.length === 0) {
        return json({ ok: false, error: "\u8BF7\u81F3\u5C11\u9009\u62E9 1 \u4E2A\u65E9\u95F4\u6216\u665A\u95F4\u62A4\u80A4\u6210\u5206" }, 400);
      }
      const skinType = sanitizeDisplayText(String(body.skinType ?? ""), 24);
      const note = sanitizeDisplayText(String(body.note ?? ""), 240);
      if (note) {
        const mod = moderateFields({ skinType, note });
        if (!mod.allowed) {
          logModeration(db, {
            source: "routines",
            action: "blocked",
            category: mod.category,
            rule: mod.matchedRule,
            snippet: buildRedactedSnippet({ note }),
            clientHash: getClientHash(req)
          });
          return json(
            { ok: false, code: "CONTENT_BLOCKED", category: mod.category, message: mod.reason },
            422
          );
        }
      }
      const code = makeShareCode();
      db.run(
        "INSERT INTO shared_routines (code, skin_type, am_ids, pm_ids, note) VALUES (?, ?, ?, ?, ?)",
        [code, skinType, JSON.stringify(amIds), JSON.stringify(pmIds), note]
      );
      return json({ ok: true, code }, 201);
    }
    if (pathname.startsWith("/api/routines/") && method === "GET") {
      const code = pathname.slice("/api/routines/".length).trim().toUpperCase();
      if (!/^[A-Z0-9]{4,12}$/.test(code)) {
        return json({ ok: false, error: "\u65B9\u6848\u7F16\u53F7\u683C\u5F0F\u4E0D\u6B63\u786E" }, 400);
      }
      const rows = db.all(
        "SELECT code, skin_type, am_ids, pm_ids, note, created_at FROM shared_routines WHERE code = ?",
        [code]
      );
      if (!rows.length) {
        return json({ ok: false, error: "\u672A\u627E\u5230\u8BE5\u62A4\u80A4\u65B9\u6848\u5FEB\u7167" }, 404);
      }
      const row = rows[0];
      return json({
        ok: true,
        routine: {
          code: String(row.code),
          skinType: String(row.skin_type ?? ""),
          amIds: JSON.parse(String(row.am_ids ?? "[]")),
          pmIds: JSON.parse(String(row.pm_ids ?? "[]")),
          note: String(row.note ?? ""),
          createdAt: String(row.created_at ?? "")
        }
      });
    }
    if (pathname === "/api/questions" && method === "GET") {
      const rows = db.all(
        "SELECT id, nickname, topic_type, content, skin_note, created_at FROM topic_requests ORDER BY id DESC LIMIT 12"
      );
      return json({ ok: true, items: rows });
    }
    if (pathname === "/api/questions" && method === "POST") {
      const body = req.json() ?? {};
      const nickname = sanitizeDisplayText(String(body.nickname ?? ""), 40);
      const topicType = sanitizeDisplayText(String(body.topicType ?? "\u6210\u5206\u89E3\u8BFB"), 32) || "\u6210\u5206\u89E3\u8BFB";
      const content = sanitizeDisplayText(String(body.content ?? ""), 500);
      const skinNote = sanitizeDisplayText(String(body.skinNote ?? ""), 80);
      if (nickname.length < 1 || content.length < 4) {
        return json({ ok: false, error: "\u8BF7\u586B\u5199\u79F0\u547C\uFF0C\u5E76\u8F93\u5165\u81F3\u5C11 4 \u4E2A\u5B57\u7684\u6210\u5206\u6216\u62A4\u80A4\u95EE\u9898" }, 400);
      }
      const mod = moderateFields({ nickname, topicType, content, skinNote });
      if (!mod.allowed) {
        logModeration(db, {
          source: "questions",
          action: "blocked",
          category: mod.category,
          rule: mod.matchedRule,
          snippet: buildRedactedSnippet({ nickname, content }),
          clientHash: getClientHash(req)
        });
        return json(
          {
            ok: false,
            code: "CONTENT_BLOCKED",
            category: mod.category,
            message: mod.reason ?? "\u5185\u5BB9\u672A\u901A\u8FC7\u5B89\u5168\u5BA1\u6838"
          },
          422
        );
      }
      const r = db.run(
        "INSERT INTO topic_requests (nickname, topic_type, content, skin_note) VALUES (?, ?, ?, ?)",
        [nickname, topicType, content, skinNote]
      );
      return json({ ok: true, id: r.lastInsertRowid }, 201);
    }
    if (pathname === "/api/treehole/quota" && method === "GET") {
      const clientHash = getClientHash(req);
      const { quota } = getQuotaState(db, clientHash);
      return json({ ok: true, quota });
    }
    if (pathname === "/api/treehole/posts" && method === "GET") {
      const clientHash = getClientHash(req);
      const board = getQueryParam(req, "board").trim();
      const q = sanitizeDisplayText(getQueryParam(req, "q"), 80);
      const sort = getQueryParam(req, "sort").trim() === "hot" ? "hot" : "latest";
      const rawLimit = Number(getQueryParam(req, "limit") || 30);
      const rawOffset = Number(getQueryParam(req, "offset") || 0);
      const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 50) : 30;
      const offset = Number.isFinite(rawOffset) ? Math.max(Math.trunc(rawOffset), 0) : 0;
      const whereClauses = ["status = 'published'"];
      const params = [];
      if (board && isValidBoard(board)) {
        whereClauses.push("board = ?");
        params.push(board);
      }
      if (q) {
        const pattern = `%${q}%`;
        whereClauses.push("(title LIKE ? OR content LIKE ? OR nickname LIKE ? OR skin_tag LIKE ?)");
        params.push(pattern, pattern, pattern, pattern);
      }
      const whereSql = whereClauses.join(" AND ");
      const orderSql = sort === "hot" ? "is_pinned DESC, (likes_count * 2 + reply_count * 3) DESC, id DESC" : "is_pinned DESC, id DESC";
      const totalRow = dbGet(db, `SELECT COUNT(*) AS cnt FROM treehole_posts WHERE ${whereSql}`, params);
      const total = Number(totalRow?.cnt ?? 0);
      const rows = db.all(
        `SELECT id, board, nickname, skin_tag, title, content, is_pinned, likes_count, reply_count, report_count, created_at
         FROM treehole_posts
         WHERE ${whereSql}
         ORDER BY ${orderSql}
         LIMIT ? OFFSET ?`,
        [...params, limit, offset]
      );
      const likedRows = db.all("SELECT post_id FROM treehole_likes WHERE client_hash = ?", [clientHash]);
      const likedSet = new Set(likedRows.map((r) => Number(r.post_id)));
      const countRows = db.all(
        "SELECT board, COUNT(*) AS cnt FROM treehole_posts WHERE status = 'published' GROUP BY board"
      );
      const boardCounts = {
        all: 0,
        vent: 0,
        help: 0,
        pitfall: 0,
        checkin: 0,
        picks: 0
      };
      for (const r of countRows) {
        const b = String(r.board);
        const c = Number(r.cnt ?? 0);
        if (b in boardCounts) boardCounts[b] = c;
        boardCounts.all += c;
      }
      const { quota } = getQuotaState(db, clientHash);
      return json({
        ok: true,
        posts: rows.map((r) => formatTreeholePost(r, likedSet)),
        total,
        boardCounts,
        quota
      });
    }
    if (pathname === "/api/treehole/posts" && method === "POST") {
      const clientHash = getClientHash(req);
      const body = req.json() ?? {};
      const board = String(body.board ?? "").trim();
      const nickname = sanitizeDisplayText(String(body.nickname ?? ""), 24);
      const skinTag = sanitizeDisplayText(String(body.skinTag ?? ""), 24);
      const title = sanitizeDisplayText(String(body.title ?? ""), 80);
      const content = sanitizeDisplayText(String(body.content ?? ""), 2e3);
      if (!isValidBoard(board)) {
        return json({ ok: false, error: "\u8BF7\u9009\u62E9\u6709\u6548\u7684\u6811\u6D1E\u677F\u5757" }, 400);
      }
      if (nickname.length < 1) {
        return json({ ok: false, error: "\u8BF7\u586B\u5199\u6811\u6D1E\u6635\u79F0\uFF081-24 \u5B57\uFF09" }, 400);
      }
      if (title.length < 2) {
        return json({ ok: false, error: "\u6807\u9898\u81F3\u5C11\u9700\u8981 2 \u4E2A\u5B57" }, 400);
      }
      if (content.length < 5) {
        return json({ ok: false, error: "\u6B63\u6587\u81F3\u5C11\u9700\u8981 5 \u4E2A\u5B57" }, 400);
      }
      const mod = moderateFields({ nickname, skinTag, title, content });
      if (!mod.allowed) {
        logModeration(db, {
          source: "treehole_post",
          action: "blocked",
          category: mod.category,
          rule: mod.matchedRule,
          snippet: buildRedactedSnippet({ title, content }),
          clientHash
        });
        return json(
          {
            ok: false,
            code: "CONTENT_BLOCKED",
            category: mod.category,
            message: mod.reason ?? "\u5185\u5BB9\u5305\u542B\u8FDD\u89C4\u4FE1\u606F\uFF0C\u5DF2\u88AB\u5B89\u5168\u5BA1\u6838\u62E6\u622A"
          },
          422
        );
      }
      const nowMs = Date.now();
      const { quota, lastPostMs } = getQuotaState(db, clientHash, nowMs);
      if (quota.postRemaining <= 0) {
        return json(
          {
            ok: false,
            code: "QUOTA_EXCEEDED",
            error: `\u4ECA\u65E5\u53D1\u5E16\u6B21\u6570\u5DF2\u8FBE\u4E0A\u9650\uFF08${TREEHOLE_DAILY_POST_LIMIT} \u5E16/\u65E5\uFF09\uFF0C\u660E\u5929\u518D\u6765\u5206\u4EAB\u5427`,
            quota
          },
          429
        );
      }
      if (lastPostMs > 0 && nowMs - lastPostMs < TREEHOLE_POST_COOLDOWN_MS) {
        const waitSec = Math.ceil((TREEHOLE_POST_COOLDOWN_MS - (nowMs - lastPostMs)) / 1e3);
        return json(
          {
            ok: false,
            code: "COOLDOWN",
            error: `\u53D1\u5E16\u592A\u5FEB\u5566\uFF0C\u8BF7 ${waitSec} \u79D2\u540E\u518D\u8BD5`,
            retryAfterSec: waitSec
          },
          429
        );
      }
      const contentHash = sha256Hex(`${board}|${title}|${content}`);
      const dup = dbGet(
        db,
        `SELECT id, created_at FROM treehole_posts
         WHERE client_hash = ? AND content_hash = ? AND status != 'deleted'
           AND created_at >= datetime('now', '-10 minutes')
         LIMIT 1`,
        [clientHash, contentHash]
      );
      if (dup) {
        return json(
          {
            ok: false,
            code: "DUPLICATE_CONTENT",
            error: "10 \u5206\u949F\u5185\u8BF7\u52FF\u91CD\u590D\u53D1\u5E03\u76F8\u540C\u5185\u5BB9\u7684\u5E16\u5B50"
          },
          429
        );
      }
      const manageToken = randomBytes(18).toString("base64url");
      const manageTokenHash = sha256Hex(manageToken);
      const insertRes = db.run(
        `INSERT INTO treehole_posts (
          board, nickname, skin_tag, title, content, content_hash,
          is_pinned, status, likes_count, reply_count, report_count, client_hash, manage_token_hash
        ) VALUES (?, ?, ?, ?, ?, ?, 0, 'published', 0, 0, 0, ?, ?)`,
        [board, nickname, skinTag, title, content, contentHash, clientHash, manageTokenHash]
      );
      bumpQuota(db, clientHash, "post", nowMs);
      const createdRow = dbGet(
        db,
        "SELECT id, board, nickname, skin_tag, title, content, is_pinned, likes_count, reply_count, report_count, created_at FROM treehole_posts WHERE id = ?",
        [Number(insertRes.lastInsertRowid)]
      );
      const { quota: updatedQuota } = getQuotaState(db, clientHash, nowMs);
      return json(
        {
          ok: true,
          post: createdRow ? formatTreeholePost(createdRow) : null,
          manageToken,
          quota: updatedQuota
        },
        201
      );
    }
    const postRepliesMatch = /^\/api\/treehole\/posts\/(\d+)\/replies$/.exec(pathname);
    if (postRepliesMatch && method === "POST") {
      const postId = Number(postRepliesMatch[1]);
      const clientHash = getClientHash(req);
      const postRow = dbGet(
        db,
        "SELECT id FROM treehole_posts WHERE id = ? AND status = 'published'",
        [postId]
      );
      if (!postRow) {
        return json({ ok: false, error: "\u8BE5\u5E16\u5B50\u4E0D\u5B58\u5728\u6216\u5DF2\u4E0D\u53EF\u89C1" }, 404);
      }
      const body = req.json() ?? {};
      const nickname = sanitizeDisplayText(String(body.nickname ?? ""), 24);
      const skinTag = sanitizeDisplayText(String(body.skinTag ?? ""), 24);
      const content = sanitizeDisplayText(String(body.content ?? ""), 1e3);
      if (nickname.length < 1) {
        return json({ ok: false, error: "\u8BF7\u586B\u5199\u56DE\u590D\u6635\u79F0\uFF081-24 \u5B57\uFF09" }, 400);
      }
      if (content.length < 2) {
        return json({ ok: false, error: "\u56DE\u590D\u5185\u5BB9\u81F3\u5C11\u9700\u8981 2 \u4E2A\u5B57" }, 400);
      }
      const mod = moderateFields({ nickname, skinTag, content });
      if (!mod.allowed) {
        logModeration(db, {
          source: "treehole_reply",
          action: "blocked",
          category: mod.category,
          rule: mod.matchedRule,
          snippet: buildRedactedSnippet({ content }),
          clientHash
        });
        return json(
          {
            ok: false,
            code: "CONTENT_BLOCKED",
            category: mod.category,
            message: mod.reason ?? "\u56DE\u590D\u5305\u542B\u8FDD\u89C4\u4FE1\u606F\uFF0C\u5DF2\u88AB\u5B89\u5168\u5BA1\u6838\u62E6\u622A"
          },
          422
        );
      }
      const nowMs = Date.now();
      const { quota, lastReplyMs } = getQuotaState(db, clientHash, nowMs);
      if (quota.replyRemaining <= 0) {
        return json(
          {
            ok: false,
            code: "QUOTA_EXCEEDED",
            error: `\u4ECA\u65E5\u56DE\u5E16\u6B21\u6570\u5DF2\u8FBE\u4E0A\u9650\uFF08${TREEHOLE_DAILY_REPLY_LIMIT} \u6761/\u65E5\uFF09`,
            quota
          },
          429
        );
      }
      if (lastReplyMs > 0 && nowMs - lastReplyMs < TREEHOLE_REPLY_COOLDOWN_MS) {
        const waitSec = Math.ceil((TREEHOLE_REPLY_COOLDOWN_MS - (nowMs - lastReplyMs)) / 1e3);
        return json(
          {
            ok: false,
            code: "COOLDOWN",
            error: `\u56DE\u590D\u592A\u5FEB\u5566\uFF0C\u8BF7 ${waitSec} \u79D2\u540E\u518D\u8BD5`,
            retryAfterSec: waitSec
          },
          429
        );
      }
      const contentHash = sha256Hex(`${postId}|${content}`);
      const dup = dbGet(
        db,
        `SELECT id FROM treehole_replies
         WHERE client_hash = ? AND content_hash = ? AND status != 'deleted'
           AND created_at >= datetime('now', '-10 minutes')
         LIMIT 1`,
        [clientHash, contentHash]
      );
      if (dup) {
        return json(
          { ok: false, code: "DUPLICATE_CONTENT", error: "10 \u5206\u949F\u5185\u8BF7\u52FF\u91CD\u590D\u53D1\u9001\u76F8\u540C\u56DE\u590D" },
          429
        );
      }
      const maxFloorRow = dbGet(
        db,
        "SELECT COALESCE(MAX(floor), 0) AS max_floor FROM treehole_replies WHERE post_id = ?",
        [postId]
      );
      const nextFloor = Number(maxFloorRow?.max_floor ?? 0) + 1;
      const insertRes = db.run(
        `INSERT INTO treehole_replies (
          post_id, floor, nickname, skin_tag, content, content_hash, status, report_count, client_hash
        ) VALUES (?, ?, ?, ?, ?, ?, 'published', 0, ?)`,
        [postId, nextFloor, nickname, skinTag, content, contentHash, clientHash]
      );
      db.run(
        "UPDATE treehole_posts SET reply_count = reply_count + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        [postId]
      );
      bumpQuota(db, clientHash, "reply", nowMs);
      const replyRow = dbGet(
        db,
        "SELECT id, post_id, floor, nickname, skin_tag, content, created_at FROM treehole_replies WHERE id = ?",
        [Number(insertRes.lastInsertRowid)]
      );
      const { quota: updatedQuota } = getQuotaState(db, clientHash, nowMs);
      return json(
        {
          ok: true,
          reply: replyRow ? formatTreeholeReply(replyRow) : null,
          quota: updatedQuota
        },
        201
      );
    }
    const postLikeMatch = /^\/api\/treehole\/posts\/(\d+)\/like$/.exec(pathname);
    if (postLikeMatch && method === "POST") {
      const postId = Number(postLikeMatch[1]);
      const clientHash = getClientHash(req);
      const postRow = dbGet(
        db,
        "SELECT id, likes_count FROM treehole_posts WHERE id = ? AND status = 'published'",
        [postId]
      );
      if (!postRow) {
        return json({ ok: false, error: "\u8BE5\u5E16\u5B50\u4E0D\u5B58\u5728\u6216\u5DF2\u4E0D\u53EF\u89C1" }, 404);
      }
      const existing = dbGet(
        db,
        "SELECT post_id FROM treehole_likes WHERE post_id = ? AND client_hash = ?",
        [postId, clientHash]
      );
      let liked = false;
      if (existing) {
        db.run("DELETE FROM treehole_likes WHERE post_id = ? AND client_hash = ?", [
          postId,
          clientHash
        ]);
        db.run(
          "UPDATE treehole_posts SET likes_count = CASE WHEN likes_count > 0 THEN likes_count - 1 ELSE 0 END WHERE id = ?",
          [postId]
        );
        liked = false;
      } else {
        db.run("INSERT OR IGNORE INTO treehole_likes (post_id, client_hash) VALUES (?, ?)", [
          postId,
          clientHash
        ]);
        db.run("UPDATE treehole_posts SET likes_count = likes_count + 1 WHERE id = ?", [postId]);
        liked = true;
      }
      const updated = dbGet(db, "SELECT likes_count FROM treehole_posts WHERE id = ?", [postId]);
      return json({
        ok: true,
        postId,
        likesCount: Number(updated?.likes_count ?? 0),
        liked
      });
    }
    const postDetailMatch = /^\/api\/treehole\/posts\/(\d+)$/.exec(pathname);
    if (postDetailMatch && method === "GET") {
      const postId = Number(postDetailMatch[1]);
      const clientHash = getClientHash(req);
      const postRow = dbGet(
        db,
        "SELECT id, board, nickname, skin_tag, title, content, is_pinned, likes_count, reply_count, report_count, created_at FROM treehole_posts WHERE id = ? AND status = 'published'",
        [postId]
      );
      if (!postRow) {
        return json({ ok: false, error: "\u8BE5\u5E16\u5B50\u4E0D\u5B58\u5728\u6216\u5DF2\u9690\u85CF" }, 404);
      }
      const likedRow = dbGet(
        db,
        "SELECT post_id FROM treehole_likes WHERE post_id = ? AND client_hash = ?",
        [postId, clientHash]
      );
      const likedSet = likedRow ? /* @__PURE__ */ new Set([postId]) : /* @__PURE__ */ new Set();
      const replyRows = db.all(
        "SELECT id, post_id, floor, nickname, skin_tag, content, created_at FROM treehole_replies WHERE post_id = ? AND status = 'published' ORDER BY floor ASC, id ASC",
        [postId]
      );
      return json({
        ok: true,
        post: formatTreeholePost(postRow, likedSet),
        replies: replyRows.map(formatTreeholeReply)
      });
    }
    if (postDetailMatch && method === "DELETE") {
      const postId = Number(postDetailMatch[1]);
      const postRow = dbGet(
        db,
        "SELECT id, manage_token_hash, status FROM treehole_posts WHERE id = ?",
        [postId]
      );
      if (!postRow || postRow.status === "deleted") {
        return json({ ok: false, error: "\u5E16\u5B50\u4E0D\u5B58\u5728" }, 404);
      }
      const manageToken = getHeader(req, "x-manage-token").trim();
      const storedHash = String(postRow.manage_token_hash ?? "");
      const isAuthor = Boolean(manageToken && storedHash) && safeTokenEquals(sha256Hex(manageToken), storedHash);
      const isAdmin = isAdminAuthorized(ctx);
      if (!isAuthor && !isAdmin) {
        return json({ ok: false, error: "\u65E0\u6743\u5220\u9664\u8BE5\u5E16\u5B50\uFF0C\u8BF7\u63D0\u4F9B\u6709\u6548\u7684\u7BA1\u7406\u53E3\u4EE4" }, 403);
      }
      db.run(
        "UPDATE treehole_posts SET status = 'deleted', updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        [postId]
      );
      logModeration(db, {
        source: "treehole_post",
        action: isAdmin ? "admin_delete" : "author_delete",
        snippet: `post#${postId}`,
        clientHash: getClientHash(req)
      });
      return json({ ok: true, deleted: true, id: postId });
    }
    if (pathname === "/api/treehole/report" && method === "POST") {
      const clientHash = getClientHash(req);
      const body = req.json() ?? {};
      const targetType = String(body.targetType ?? "").trim();
      const targetId = Number(body.targetId);
      const reason = sanitizeDisplayText(String(body.reason ?? ""), 80);
      const detail = sanitizeDisplayText(String(body.detail ?? ""), 300);
      if (targetType !== "post" && targetType !== "reply") {
        return json({ ok: false, error: "\u65E0\u6548\u7684\u4E3E\u62A5\u76EE\u6807\u7C7B\u578B" }, 400);
      }
      if (!Number.isInteger(targetId) || targetId <= 0) {
        return json({ ok: false, error: "\u65E0\u6548\u7684\u4E3E\u62A5\u76EE\u6807\u7F16\u53F7" }, 400);
      }
      if (!reason) {
        return json({ ok: false, error: "\u8BF7\u9009\u62E9\u6216\u586B\u5199\u4E3E\u62A5\u539F\u56E0" }, 400);
      }
      const tableName = targetType === "post" ? "treehole_posts" : "treehole_replies";
      const targetRow = dbGet(db, `SELECT id, status${targetType === "reply" ? ", post_id" : ""} FROM ${tableName} WHERE id = ?`, [
        targetId
      ]);
      if (!targetRow || targetRow.status === "deleted") {
        return json({ ok: false, error: "\u4E3E\u62A5\u76EE\u6807\u4E0D\u5B58\u5728" }, 404);
      }
      const existing = dbGet(
        db,
        "SELECT id FROM treehole_reports WHERE target_type = ? AND target_id = ? AND reporter_hash = ?",
        [targetType, targetId, clientHash]
      );
      if (existing) {
        return json({
          ok: true,
          reported: false,
          autoHidden: targetRow.status === "hidden",
          message: "\u60A8\u5DF2\u4E3E\u62A5\u8FC7\u8BE5\u5185\u5BB9\uFF0C\u611F\u8C22\u5171\u540C\u7EF4\u62A4\u793E\u533A\u6E05\u6717"
        });
      }
      db.run(
        "INSERT INTO treehole_reports (target_type, target_id, reporter_hash, reason, detail) VALUES (?, ?, ?, ?, ?)",
        [targetType, targetId, clientHash, reason, detail]
      );
      const cntRow = dbGet(
        db,
        "SELECT COUNT(*) AS cnt FROM treehole_reports WHERE target_type = ? AND target_id = ?",
        [targetType, targetId]
      );
      const reportCount = Number(cntRow?.cnt ?? 1);
      let autoHidden = false;
      if (reportCount >= REPORT_AUTO_HIDE_THRESHOLD) {
        db.run(`UPDATE ${tableName} SET report_count = ?, status = 'hidden' WHERE id = ?`, [
          reportCount,
          targetId
        ]);
        if (targetType === "reply" && targetRow.post_id) {
          db.run(
            "UPDATE treehole_posts SET reply_count = (SELECT COUNT(*) FROM treehole_replies WHERE post_id = ? AND status = 'published') WHERE id = ?",
            [Number(targetRow.post_id), Number(targetRow.post_id)]
          );
        }
        autoHidden = true;
        logModeration(db, {
          source: `treehole_${targetType}`,
          action: "auto_hide",
          category: "community_report",
          rule: `reports>=${REPORT_AUTO_HIDE_THRESHOLD}`,
          snippet: `${targetType}#${targetId} (${reason})`,
          clientHash
        });
      } else {
        db.run(`UPDATE ${tableName} SET report_count = ? WHERE id = ?`, [reportCount, targetId]);
      }
      return json({
        ok: true,
        reported: true,
        autoHidden,
        message: autoHidden ? "\u8BE5\u5185\u5BB9\u56E0\u6536\u5230\u591A\u4F4D\u793E\u533A\u7528\u6237\u4E3E\u62A5\u5DF2\u89E6\u53D1\u81EA\u52A8\u9690\u85CF" : "\u4E3E\u62A5\u5DF2\u8BB0\u5F55\uFF0C\u611F\u8C22\u5171\u540C\u7EF4\u62A4\u6E05\u6717\u62A4\u80A4\u793E\u533A"
      });
    }
    if (pathname === "/api/treehole/admin/moderate" && method === "POST") {
      if (!isAdminAuthorized(ctx)) {
        return json({ ok: false, error: "\u7BA1\u7406\u5458\u53E3\u4EE4\u672A\u914D\u7F6E\u6216\u6821\u9A8C\u5931\u8D25" }, 403);
      }
      const body = req.json() ?? {};
      const action = String(body.action ?? "").trim();
      if (action === "logs") {
        const rawLimit = Number(body.limit ?? 50);
        const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 100) : 50;
        const logs = db.all(
          "SELECT id, source, action, category, rule, snippet, created_at FROM moderation_logs ORDER BY id DESC LIMIT ?",
          [limit]
        );
        return json({ ok: true, logs });
      }
      if (action === "hide" || action === "restore") {
        const targetType = String(body.targetType ?? "post").trim();
        const targetId = body.targetId;
        const nextStatus = action === "hide" ? "hidden" : "published";
        if (targetType === "post") {
          const idNum = Number(targetId);
          if (!Number.isInteger(idNum) || idNum <= 0) {
            return json({ ok: false, error: "\u65E0\u6548\u7684\u5E16\u5B50\u7F16\u53F7" }, 400);
          }
          db.run("UPDATE treehole_posts SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", [
            nextStatus,
            idNum
          ]);
        } else if (targetType === "reply") {
          const idNum = Number(targetId);
          if (!Number.isInteger(idNum) || idNum <= 0) {
            return json({ ok: false, error: "\u65E0\u6548\u7684\u56DE\u590D\u7F16\u53F7" }, 400);
          }
          const replyRow = dbGet(db, "SELECT post_id FROM treehole_replies WHERE id = ?", [idNum]);
          db.run("UPDATE treehole_replies SET status = ? WHERE id = ?", [nextStatus, idNum]);
          if (replyRow?.post_id) {
            db.run(
              "UPDATE treehole_posts SET reply_count = (SELECT COUNT(*) FROM treehole_replies WHERE post_id = ? AND status = 'published') WHERE id = ?",
              [Number(replyRow.post_id), Number(replyRow.post_id)]
            );
          }
        } else if (targetType === "video") {
          const idStr = String(targetId ?? "").trim();
          if (!idStr) return json({ ok: false, error: "\u65E0\u6548\u7684\u89C6\u9891\u7F16\u53F7" }, 400);
          db.run("UPDATE video_uploads SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", [
            nextStatus,
            idStr
          ]);
        } else {
          return json({ ok: false, error: "\u65E0\u6548\u7684 targetType" }, 400);
        }
        logModeration(db, {
          source: `admin_${targetType}`,
          action,
          snippet: `${targetType}#${String(targetId)} -> ${nextStatus}`,
          clientHash: getClientHash(req)
        });
        return json({ ok: true, action, targetType, targetId, status: nextStatus });
      }
      return json({ ok: false, error: "\u4E0D\u652F\u6301\u7684\u7BA1\u7406\u64CD\u4F5C\uFF08\u4EC5\u652F\u6301 hide / restore / logs\uFF09" }, 400);
    }
    if (pathname === "/api/videos" && method === "GET") {
      const category = getQueryParam(req, "category").trim();
      const sourceType = getQueryParam(req, "sourceType").trim();
      const q = sanitizeDisplayText(getQueryParam(req, "q"), 80);
      const whereClauses = ["status = 'published'"];
      const params = [];
      if (category && isValidVideoCategory(category)) {
        whereClauses.push("category = ?");
        params.push(category);
      }
      if (sourceType === "upload" || sourceType === "external") {
        whereClauses.push("source_type = ?");
        params.push(sourceType);
      }
      if (q) {
        const pattern = `%${q}%`;
        whereClauses.push(
          "(title LIKE ? OR speaker_name LIKE ? OR city LIKE ? OR offline_event_tag LIKE ? OR description LIKE ?)"
        );
        params.push(pattern, pattern, pattern, pattern, pattern);
      }
      const rows = db.all(
        `SELECT id, title, speaker_name, city, category, offline_event_tag, description,
                source_type, external_url, mime_type, total_bytes, duration_sec, likes_count, created_at
         FROM video_uploads
         WHERE ${whereClauses.join(" AND ")}
         ORDER BY created_at DESC, rowid DESC
         LIMIT 50`,
        params
      );
      return json({
        ok: true,
        videos: rows.map(formatVideoItem),
        limits: VIDEO_LIMITS
      });
    }
    if (pathname === "/api/videos/init" && method === "POST") {
      const clientHash = getClientHash(req);
      const body = req.json() ?? {};
      const title = sanitizeDisplayText(String(body.title ?? ""), 80);
      const speakerName = sanitizeDisplayText(String(body.speakerName ?? ""), 32);
      const city = sanitizeDisplayText(String(body.city ?? ""), 24);
      const category = String(body.category ?? "").trim();
      const offlineEventTag = sanitizeDisplayText(String(body.offlineEventTag ?? ""), 40);
      const description = sanitizeDisplayText(String(body.description ?? ""), 600);
      const filename = sanitizeDisplayText(String(body.filename ?? "video.mp4"), 120);
      const mimeType = String(body.mimeType ?? "").trim().toLowerCase();
      const totalBytes = Number(body.totalBytes);
      const durationSec = Math.max(0, Math.min(7200, Math.trunc(Number(body.durationSec ?? 0) || 0)));
      const rawChunkSize = Number(body.chunkSize ?? VIDEO_DEFAULT_CHUNK_BYTES);
      const chunkSize = Number.isFinite(rawChunkSize) ? Math.min(Math.max(Math.trunc(rawChunkSize), VIDEO_MIN_CHUNK_BYTES), VIDEO_MAX_CHUNK_BYTES) : VIDEO_DEFAULT_CHUNK_BYTES;
      if (title.length < 2) {
        return json({ ok: false, error: "\u89C6\u9891\u6807\u9898\u81F3\u5C11\u9700\u8981 2 \u4E2A\u5B57" }, 400);
      }
      if (speakerName.length < 1) {
        return json({ ok: false, error: "\u8BF7\u586B\u5199\u5206\u4EAB\u4EBA\u79F0\u547C" }, 400);
      }
      if (!isValidVideoCategory(category)) {
        return json({ ok: false, error: "\u8BF7\u9009\u62E9\u6709\u6548\u7684\u89C6\u9891\u5206\u7C7B" }, 400);
      }
      if (!VIDEO_ALLOWED_MIMES.includes(mimeType)) {
        return json(
          { ok: false, error: "\u4EC5\u652F\u6301 MP4 (video/mp4)\u3001WebM (video/webm) \u6216 MOV (video/quicktime) \u683C\u5F0F" },
          400
        );
      }
      if (!Number.isInteger(totalBytes) || totalBytes < 16 || totalBytes > VIDEO_MAX_BYTES) {
        return json(
          {
            ok: false,
            error: `\u89C6\u9891\u4F53\u79EF\u9700\u5728 16 \u5B57\u8282\u81F3 25 MiB\uFF08${VIDEO_MAX_BYTES} \u5B57\u8282\uFF09\u4EE5\u5185\uFF0C\u8D85\u957F\u89C6\u9891\u8BF7\u4F7F\u7528\u5408\u89C4\u5916\u94FE\u6295\u7A3F`
          },
          400
        );
      }
      const mod = moderateFields({ title, speakerName, city, offlineEventTag, description });
      if (!mod.allowed) {
        logModeration(db, {
          source: "video_init",
          action: "blocked",
          category: mod.category,
          rule: mod.matchedRule,
          snippet: buildRedactedSnippet({ title, description }),
          clientHash
        });
        return json(
          {
            ok: false,
            code: "CONTENT_BLOCKED",
            category: mod.category,
            message: mod.reason ?? "\u89C6\u9891\u4FE1\u606F\u672A\u901A\u8FC7\u5185\u5BB9\u5B89\u5168\u5BA1\u6838"
          },
          422
        );
      }
      const totalChunks = Math.ceil(totalBytes / chunkSize);
      const videoId = `vid_${randomBytes(8).toString("hex")}`;
      const uploadToken = randomBytes(20).toString("base64url");
      const manageToken = randomBytes(18).toString("base64url");
      db.run(
        `INSERT INTO video_uploads (
          id, title, speaker_name, city, category, offline_event_tag, description,
          source_type, external_url, filename, mime_type, total_bytes, chunk_size,
          total_chunks, received_chunks, duration_sec, status,
          upload_token_hash, manage_token_hash, client_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'upload', '', ?, ?, ?, ?, ?, 0, ?, 'uploading', ?, ?, ?)`,
        [
          videoId,
          title,
          speakerName,
          city,
          category,
          offlineEventTag,
          description,
          filename,
          mimeType,
          totalBytes,
          chunkSize,
          totalChunks,
          durationSec,
          sha256Hex(uploadToken),
          sha256Hex(manageToken),
          clientHash
        ]
      );
      return json(
        {
          ok: true,
          videoId,
          uploadToken,
          manageToken,
          chunkSize,
          totalChunks
        },
        201
      );
    }
    if (pathname === "/api/videos/external" && method === "POST") {
      const clientHash = getClientHash(req);
      const body = req.json() ?? {};
      const title = sanitizeDisplayText(String(body.title ?? ""), 80);
      const speakerName = sanitizeDisplayText(String(body.speakerName ?? ""), 32);
      const city = sanitizeDisplayText(String(body.city ?? ""), 24);
      const category = String(body.category ?? "").trim();
      const offlineEventTag = sanitizeDisplayText(String(body.offlineEventTag ?? ""), 40);
      const description = sanitizeDisplayText(String(body.description ?? ""), 600);
      const externalUrl = String(body.externalUrl ?? "").trim().slice(0, 500);
      const durationSec = Math.max(0, Math.min(14400, Math.trunc(Number(body.durationSec ?? 0) || 0)));
      if (title.length < 2) {
        return json({ ok: false, error: "\u89C6\u9891\u6807\u9898\u81F3\u5C11\u9700\u8981 2 \u4E2A\u5B57" }, 400);
      }
      if (speakerName.length < 1) {
        return json({ ok: false, error: "\u8BF7\u586B\u5199\u5206\u4EAB\u4EBA\u79F0\u547C" }, 400);
      }
      if (!isValidVideoCategory(category)) {
        return json({ ok: false, error: "\u8BF7\u9009\u62E9\u6709\u6548\u7684\u89C6\u9891\u5206\u7C7B" }, 400);
      }
      if (!isValidExternalVideoUrl(externalUrl)) {
        return json(
          {
            ok: false,
            error: "\u5916\u94FE\u4EC5\u652F\u6301 HTTPS \u7684 bilibili.com / b23.tv \u6216\u76F4\u63A5 .mp4 / .webm \u89C6\u9891\u94FE\u63A5"
          },
          400
        );
      }
      const mod = moderateFields({ title, speakerName, city, offlineEventTag, description });
      if (!mod.allowed) {
        logModeration(db, {
          source: "video_external",
          action: "blocked",
          category: mod.category,
          rule: mod.matchedRule,
          snippet: buildRedactedSnippet({ title, description }),
          clientHash
        });
        return json(
          {
            ok: false,
            code: "CONTENT_BLOCKED",
            category: mod.category,
            message: mod.reason ?? "\u89C6\u9891\u6295\u7A3F\u4FE1\u606F\u5305\u542B\u8FDD\u89C4\u6216\u5F15\u6D41\u5185\u5BB9\uFF0C\u5DF2\u88AB\u62E6\u622A"
          },
          422
        );
      }
      const videoId = `vid_${randomBytes(8).toString("hex")}`;
      const manageToken = randomBytes(18).toString("base64url");
      const finalStatus = ctx.env?.VIDEO_REQUIRE_REVIEW === "1" ? "pending_review" : "published";
      const mimeType = externalUrl.toLowerCase().endsWith(".webm") ? "video/webm" : "video/mp4";
      db.run(
        `INSERT INTO video_uploads (
          id, title, speaker_name, city, category, offline_event_tag, description,
          source_type, external_url, filename, mime_type, total_bytes, chunk_size,
          total_chunks, received_chunks, duration_sec, status,
          upload_token_hash, manage_token_hash, client_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'external', ?, '', ?, 0, 0, 0, 0, ?, ?, '', ?, ?)`,
        [
          videoId,
          title,
          speakerName,
          city,
          category,
          offlineEventTag,
          description,
          externalUrl,
          mimeType,
          durationSec,
          finalStatus,
          sha256Hex(manageToken),
          clientHash
        ]
      );
      const row = dbGet(
        db,
        "SELECT id, title, speaker_name, city, category, offline_event_tag, description, source_type, external_url, mime_type, total_bytes, duration_sec, likes_count, created_at FROM video_uploads WHERE id = ?",
        [videoId]
      );
      return json(
        {
          ok: true,
          video: row ? formatVideoItem(row) : null,
          manageToken,
          status: finalStatus
        },
        201
      );
    }
    const videoChunkMatch = /^\/api\/videos\/([a-zA-Z0-9_-]+)\/chunk$/.exec(pathname);
    if (videoChunkMatch && method === "POST") {
      const videoId = videoChunkMatch[1];
      const video = dbGet(
        db,
        "SELECT id, status, total_chunks, chunk_size, upload_token_hash FROM video_uploads WHERE id = ?",
        [videoId]
      );
      if (!video || video.status !== "uploading") {
        return json({ ok: false, error: "\u4E0A\u4F20\u4EFB\u52A1\u4E0D\u5B58\u5728\u6216\u5DF2\u7ED3\u675F" }, 404);
      }
      const uploadToken = getHeader(req, "x-upload-token").trim();
      if (!uploadToken || !safeTokenEquals(sha256Hex(uploadToken), String(video.upload_token_hash ?? ""))) {
        return json({ ok: false, error: "\u4E0A\u4F20\u4EE4\u724C\u6821\u9A8C\u5931\u8D25" }, 403);
      }
      const contentType = getHeader(req, "content-type").toLowerCase();
      let chunkIndex = -1;
      let chunkBuf = Buffer.alloc(0);
      if (contentType.includes("application/json")) {
        const body = req.json() ?? {};
        chunkIndex = Number(body.index);
        const dataBase64 = String(body.dataBase64 ?? "");
        if (!dataBase64) {
          return json({ ok: false, error: "\u7F3A\u5C11\u5206\u7247\u6570\u636E dataBase64" }, 400);
        }
        chunkBuf = Buffer.from(dataBase64, "base64");
      } else {
        const idxStr = getHeader(req, "x-chunk-index").trim() || getQueryParam(req, "index").trim();
        if (idxStr !== "") {
          chunkIndex = Number(idxStr);
          chunkBuf = toBuffer(req.body);
        } else {
          const parsed = req.json();
          if (parsed && typeof parsed.dataBase64 === "string") {
            chunkIndex = Number(parsed.index);
            chunkBuf = Buffer.from(parsed.dataBase64, "base64");
          } else {
            return json({ ok: false, error: "\u8BF7\u63D0\u4F9B X-Chunk-Index \u5934\uFF08\u6216 ?index=\uFF09\u4E0E\u5206\u7247\u6570\u636E" }, 400);
          }
        }
      }
      const totalChunks = Number(video.total_chunks);
      if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= totalChunks) {
        return json(
          { ok: false, error: `\u65E0\u6548\u7684\u5206\u7247\u5E8F\u53F7\uFF08\u9700\u5728 0..${totalChunks - 1} \u8303\u56F4\u5185\uFF09` },
          400
        );
      }
      if (chunkBuf.length === 0 || chunkBuf.length > VIDEO_MAX_CHUNK_BYTES) {
        return json(
          {
            ok: false,
            error: `\u5355\u5206\u7247\u5927\u5C0F\u9700\u5728 1 \u5B57\u8282\u81F3 ${VIDEO_MAX_CHUNK_BYTES} \u5B57\u8282\u4EE5\u5185`
          },
          400
        );
      }
      db.run(
        "INSERT OR REPLACE INTO video_chunks (video_id, chunk_index, byte_length, data) VALUES (?, ?, ?, ?)",
        [videoId, chunkIndex, chunkBuf.length, chunkBuf]
      );
      const cntRow = dbGet(
        db,
        "SELECT COUNT(*) AS cnt FROM video_chunks WHERE video_id = ?",
        [videoId]
      );
      const receivedChunks = Number(cntRow?.cnt ?? 0);
      db.run(
        "UPDATE video_uploads SET received_chunks = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        [receivedChunks, videoId]
      );
      return json({
        ok: true,
        videoId,
        index: chunkIndex,
        receivedChunks,
        totalChunks
      });
    }
    const videoCompleteMatch = /^\/api\/videos\/([a-zA-Z0-9_-]+)\/complete$/.exec(pathname);
    if (videoCompleteMatch && method === "POST") {
      const videoId = videoCompleteMatch[1];
      const video = dbGet(
        db,
        "SELECT id, status, mime_type, total_bytes, total_chunks, upload_token_hash FROM video_uploads WHERE id = ?",
        [videoId]
      );
      if (!video || video.status === "deleted") {
        return json({ ok: false, error: "\u4E0A\u4F20\u4EFB\u52A1\u4E0D\u5B58\u5728" }, 404);
      }
      const uploadToken = getHeader(req, "x-upload-token").trim();
      if (!uploadToken || !safeTokenEquals(sha256Hex(uploadToken), String(video.upload_token_hash ?? ""))) {
        return json({ ok: false, error: "\u4E0A\u4F20\u4EE4\u724C\u6821\u9A8C\u5931\u8D25" }, 403);
      }
      const agg = dbGet(
        db,
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(byte_length), 0) AS total FROM video_chunks WHERE video_id = ?",
        [videoId]
      );
      const chunkCount = Number(agg?.cnt ?? 0);
      const totalReceivedBytes = Number(agg?.total ?? 0);
      const expectedChunks = Number(video.total_chunks);
      const expectedBytes = Number(video.total_bytes);
      if (chunkCount !== expectedChunks || totalReceivedBytes !== expectedBytes) {
        return json(
          {
            ok: false,
            error: `\u5206\u7247\u5C1A\u672A\u5B8C\u6574\uFF1A\u5DF2\u6536\u5230 ${chunkCount}/${expectedChunks} \u7247\uFF08${totalReceivedBytes}/${expectedBytes} \u5B57\u8282\uFF09`
          },
          400
        );
      }
      const firstChunkRow = dbGet(
        db,
        "SELECT data FROM video_chunks WHERE video_id = ? AND chunk_index = 0",
        [videoId]
      );
      const firstBuf = toBuffer(firstChunkRow?.data);
      if (!hasValidVideoMagic(firstBuf, String(video.mime_type ?? "video/mp4"))) {
        db.run("DELETE FROM video_chunks WHERE video_id = ?", [videoId]);
        db.run(
          "UPDATE video_uploads SET status = 'rejected', updated_at = CURRENT_TIMESTAMP WHERE id = ?",
          [videoId]
        );
        logModeration(db, {
          source: "video_complete",
          action: "invalid_magic",
          category: "security",
          snippet: `video#${videoId} mime=${String(video.mime_type)}`,
          clientHash: getClientHash(req)
        });
        return json(
          {
            ok: false,
            code: "INVALID_VIDEO_MAGIC",
            error: "\u6587\u4EF6\u5934\u9B54\u6570\u6821\u9A8C\u672A\u901A\u8FC7\uFF1A\u4EC5\u5141\u8BB8\u771F\u5B9E\u7684 MP4/MOV\uFF08\u542B ftyp \u5934\uFF09\u6216 WebM \u89C6\u9891\u6587\u4EF6"
          },
          400
        );
      }
      const finalStatus = ctx.env?.VIDEO_REQUIRE_REVIEW === "1" ? "pending_review" : "published";
      db.run(
        "UPDATE video_uploads SET status = ?, received_chunks = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        [finalStatus, chunkCount, videoId]
      );
      const updatedRow = dbGet(
        db,
        "SELECT id, title, speaker_name, city, category, offline_event_tag, description, source_type, external_url, mime_type, total_bytes, duration_sec, likes_count, created_at FROM video_uploads WHERE id = ?",
        [videoId]
      );
      return json({
        ok: true,
        video: updatedRow ? formatVideoItem(updatedRow) : null,
        status: finalStatus
      });
    }
    const videoStreamMatch = /^\/api\/videos\/([a-zA-Z0-9_-]+)\/stream$/.exec(pathname);
    if (videoStreamMatch && (method === "GET" || method === "HEAD")) {
      const videoId = videoStreamMatch[1];
      const video = dbGet(
        db,
        "SELECT id, mime_type, total_bytes, chunk_size, source_type FROM video_uploads WHERE id = ? AND status = 'published'",
        [videoId]
      );
      if (!video || video.source_type !== "upload") {
        return json({ ok: false, error: "\u89C6\u9891\u4E0D\u5B58\u5728\u6216\u6682\u4E0D\u53EF\u64AD\u653E" }, 404);
      }
      const totalBytes = Number(video.total_bytes);
      const chunkSize = Number(video.chunk_size) || VIDEO_DEFAULT_CHUNK_BYTES;
      const mimeType = String(video.mime_type || "video/mp4");
      const rangeHeader = getHeader(req, "range");
      const baseHeaders = {
        "Content-Type": mimeType,
        "Accept-Ranges": "bytes",
        "Cache-Control": "public, max-age=3600",
        "X-Content-Type-Options": "nosniff"
      };
      if (method === "HEAD" && !rangeHeader) {
        return makeBinaryResponse(ctx, Buffer.alloc(0), 200, {
          ...baseHeaders,
          "Content-Length": String(totalBytes)
        });
      }
      let start = 0;
      let end = Math.min(totalBytes - 1, VIDEO_MAX_STREAM_RANGE_BYTES - 1);
      let statusCode = 206;
      if (rangeHeader) {
        const parsed = parseRangeHeader(rangeHeader, totalBytes);
        if (parsed === "invalid") {
          return makeBinaryResponse(ctx, Buffer.alloc(0), 416, {
            ...baseHeaders,
            "Content-Range": `bytes */${totalBytes}`,
            "Content-Length": "0"
          });
        }
        if (parsed) {
          start = parsed.start;
          end = Math.min(parsed.end, start + VIDEO_MAX_STREAM_RANGE_BYTES - 1, totalBytes - 1);
          statusCode = 206;
        }
      } else if (totalBytes <= VIDEO_MAX_STREAM_RANGE_BYTES) {
        start = 0;
        end = totalBytes - 1;
        statusCode = 200;
      } else {
        start = 0;
        end = VIDEO_MAX_STREAM_RANGE_BYTES - 1;
        statusCode = 206;
      }
      const expectedLen = end - start + 1;
      const responseHeaders = {
        ...baseHeaders,
        "Content-Length": String(expectedLen),
        ...statusCode === 206 ? { "Content-Range": `bytes ${start}-${end}/${totalBytes}` } : {}
      };
      if (method === "HEAD") {
        return makeBinaryResponse(ctx, Buffer.alloc(0), statusCode, responseHeaders);
      }
      const startChunk = Math.floor(start / chunkSize);
      const endChunk = Math.floor(end / chunkSize);
      const chunkRows = db.all(
        "SELECT chunk_index, data FROM video_chunks WHERE video_id = ? AND chunk_index >= ? AND chunk_index <= ? ORDER BY chunk_index ASC",
        [videoId, startChunk, endChunk]
      );
      const slices = [];
      for (const row of chunkRows) {
        const idx = Number(row.chunk_index);
        const buf = toBuffer(row.data);
        const chunkGlobalStart = idx * chunkSize;
        const sliceStart = Math.max(0, start - chunkGlobalStart);
        const sliceEnd = Math.min(buf.length, end - chunkGlobalStart + 1);
        if (sliceEnd > sliceStart) {
          slices.push(buf.subarray(sliceStart, sliceEnd));
        }
      }
      const outBuf = Buffer.concat(slices);
      responseHeaders["Content-Length"] = String(outBuf.length);
      if (statusCode === 206 && outBuf.length > 0) {
        responseHeaders["Content-Range"] = `bytes ${start}-${start + outBuf.length - 1}/${totalBytes}`;
      }
      return makeBinaryResponse(ctx, outBuf, statusCode, responseHeaders);
    }
    const videoLikeMatch = /^\/api\/videos\/([a-zA-Z0-9_-]+)\/like$/.exec(pathname);
    if (videoLikeMatch && method === "POST") {
      const videoId = videoLikeMatch[1];
      const clientHash = getClientHash(req);
      const video = dbGet(
        db,
        "SELECT id, likes_count FROM video_uploads WHERE id = ? AND status = 'published'",
        [videoId]
      );
      if (!video) {
        return json({ ok: false, error: "\u89C6\u9891\u4E0D\u5B58\u5728\u6216\u5DF2\u4E0D\u53EF\u89C1" }, 404);
      }
      const existing = dbGet(
        db,
        "SELECT video_id FROM video_likes WHERE video_id = ? AND client_hash = ?",
        [videoId, clientHash]
      );
      let liked = false;
      if (existing) {
        db.run("DELETE FROM video_likes WHERE video_id = ? AND client_hash = ?", [
          videoId,
          clientHash
        ]);
        db.run(
          "UPDATE video_uploads SET likes_count = CASE WHEN likes_count > 0 THEN likes_count - 1 ELSE 0 END WHERE id = ?",
          [videoId]
        );
        liked = false;
      } else {
        db.run("INSERT OR IGNORE INTO video_likes (video_id, client_hash) VALUES (?, ?)", [
          videoId,
          clientHash
        ]);
        db.run("UPDATE video_uploads SET likes_count = likes_count + 1 WHERE id = ?", [videoId]);
        liked = true;
      }
      const updated = dbGet(db, "SELECT likes_count FROM video_uploads WHERE id = ?", [videoId]);
      return json({
        ok: true,
        videoId,
        likesCount: Number(updated?.likes_count ?? 0),
        liked
      });
    }
    const videoReportMatch = /^\/api\/videos\/([a-zA-Z0-9_-]+)\/report$/.exec(pathname);
    if (videoReportMatch && method === "POST") {
      const videoId = videoReportMatch[1];
      const clientHash = getClientHash(req);
      const body = req.json() ?? {};
      const reason = sanitizeDisplayText(String(body.reason ?? ""), 80);
      const detail = sanitizeDisplayText(String(body.detail ?? ""), 300);
      if (!reason) {
        return json({ ok: false, error: "\u8BF7\u9009\u62E9\u6216\u586B\u5199\u4E3E\u62A5\u539F\u56E0" }, 400);
      }
      const video = dbGet(db, "SELECT id, status FROM video_uploads WHERE id = ?", [videoId]);
      if (!video || video.status === "deleted") {
        return json({ ok: false, error: "\u89C6\u9891\u4E0D\u5B58\u5728" }, 404);
      }
      const existing = dbGet(
        db,
        "SELECT id FROM video_reports WHERE video_id = ? AND reporter_hash = ?",
        [videoId, clientHash]
      );
      if (existing) {
        return json({
          ok: true,
          reported: false,
          autoHidden: video.status === "hidden",
          message: "\u60A8\u5DF2\u4E3E\u62A5\u8FC7\u8BE5\u89C6\u9891\uFF0C\u611F\u8C22\u534F\u52A9\u7EF4\u62A4\u793E\u533A\u6E05\u6717"
        });
      }
      db.run(
        "INSERT INTO video_reports (video_id, reporter_hash, reason, detail) VALUES (?, ?, ?, ?)",
        [videoId, clientHash, reason, detail]
      );
      const cntRow = dbGet(
        db,
        "SELECT COUNT(*) AS cnt FROM video_reports WHERE video_id = ?",
        [videoId]
      );
      const reportCount = Number(cntRow?.cnt ?? 1);
      let autoHidden = false;
      if (reportCount >= REPORT_AUTO_HIDE_THRESHOLD) {
        db.run(
          "UPDATE video_uploads SET report_count = ?, status = 'hidden', updated_at = CURRENT_TIMESTAMP WHERE id = ?",
          [reportCount, videoId]
        );
        autoHidden = true;
        logModeration(db, {
          source: "video",
          action: "auto_hide",
          category: "community_report",
          rule: `reports>=${REPORT_AUTO_HIDE_THRESHOLD}`,
          snippet: `video#${videoId} (${reason})`,
          clientHash
        });
      } else {
        db.run("UPDATE video_uploads SET report_count = ? WHERE id = ?", [reportCount, videoId]);
      }
      return json({
        ok: true,
        reported: true,
        autoHidden,
        message: autoHidden ? "\u8BE5\u89C6\u9891\u56E0\u6536\u5230\u591A\u4F4D\u7528\u6237\u4E3E\u62A5\u5DF2\u81EA\u52A8\u9690\u85CF" : "\u4E3E\u62A5\u5DF2\u8BB0\u5F55\uFF0C\u611F\u8C22\u5171\u540C\u7EF4\u62A4\u6E05\u6717\u89C6\u9891\u793E\u533A"
      });
    }
    const videoDeleteMatch = /^\/api\/videos\/([a-zA-Z0-9_-]+)$/.exec(pathname);
    if (videoDeleteMatch && method === "DELETE") {
      const videoId = videoDeleteMatch[1];
      const video = dbGet(
        db,
        "SELECT id, status, manage_token_hash FROM video_uploads WHERE id = ?",
        [videoId]
      );
      if (!video || video.status === "deleted") {
        return json({ ok: false, error: "\u89C6\u9891\u4E0D\u5B58\u5728" }, 404);
      }
      const manageToken = getHeader(req, "x-manage-token").trim();
      const storedHash = String(video.manage_token_hash ?? "");
      const isAuthor = Boolean(manageToken && storedHash) && safeTokenEquals(sha256Hex(manageToken), storedHash);
      const isAdmin = isAdminAuthorized(ctx);
      if (!isAuthor && !isAdmin) {
        return json({ ok: false, error: "\u65E0\u6743\u5220\u9664\u8BE5\u89C6\u9891\uFF0C\u8BF7\u63D0\u4F9B\u6709\u6548\u7684\u7BA1\u7406\u53E3\u4EE4" }, 403);
      }
      db.run("DELETE FROM video_chunks WHERE video_id = ?", [videoId]);
      db.run(
        "UPDATE video_uploads SET status = 'deleted', updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        [videoId]
      );
      logModeration(db, {
        source: "video",
        action: isAdmin ? "admin_delete" : "author_delete",
        snippet: `video#${videoId}`,
        clientHash: getClientHash(req)
      });
      return json({ ok: true, deleted: true, id: videoId });
    }
    if (pathname === "/api/snapshots" && method === "POST") {
      const clientHash = getClientHash(req);
      const rawBody = req.json() ?? {};
      const source = rawBody.payload && typeof rawBody.payload === "object" && !Array.isArray(rawBody.payload) ? rawBody.payload : rawBody;
      const rawKind = String(source.kind ?? "passport").trim();
      if (!SNAPSHOT_KINDS.includes(rawKind)) {
        return json({ ok: false, error: "\u65E0\u6548\u7684\u5FEB\u7167\u7C7B\u578B kind" }, 400);
      }
      const kind = rawKind;
      const skinType = sanitizeDisplayText(String(source.skinType ?? ""), 24);
      if (skinType) {
        const mod = moderateFields({ skinType });
        if (!mod.allowed) {
          return json(
            { ok: false, code: "CONTENT_BLOCKED", error: mod.reason ?? "\u80A4\u8D28\u6807\u8BC6\u672A\u901A\u8FC7\u5BA1\u6838" },
            400
          );
        }
      }
      const payloadObj = { kind };
      if (skinType) payloadObj.skinType = skinType;
      if (source.quizAnswers && typeof source.quizAnswers === "object" && !Array.isArray(source.quizAnswers)) {
        payloadObj.quizAnswers = source.quizAnswers;
      }
      if (source.routine && typeof source.routine === "object" && !Array.isArray(source.routine)) {
        payloadObj.routine = source.routine;
      }
      if (source.meta && typeof source.meta === "object" && !Array.isArray(source.meta)) {
        payloadObj.meta = source.meta;
      }
      const payloadJson = JSON.stringify(payloadObj);
      if (Buffer.byteLength(payloadJson, "utf8") > SNAPSHOT_MAX_BYTES) {
        return json({ ok: false, error: "\u5355\u6761\u5FEB\u7167\u6570\u636E\u4E0D\u80FD\u8D85\u8FC7 16KB" }, 413);
      }
      const code = makeSnapshotShortCode(db);
      db.run(
        "INSERT INTO snapshots (code, kind, skin_type, payload_json, client_hash) VALUES (?, ?, ?, ?, ?)",
        [code, kind, skinType, payloadJson, clientHash]
      );
      const createdRow = dbGet(db, "SELECT created_at FROM snapshots WHERE code = ?", [code]);
      const createdAt = String(createdRow?.created_at ?? (/* @__PURE__ */ new Date()).toISOString());
      const snapshot = {
        ...payloadObj,
        code,
        createdAt
      };
      return json(
        {
          ok: true,
          code,
          url: `https://dermlogic.congjianai.com/?from=poster&code=${encodeURIComponent(code)}`,
          snapshot
        },
        201
      );
    }
    const snapshotGetMatch = /^\/api\/snapshots\/([a-zA-Z0-9_-]+)$/.exec(pathname);
    if (snapshotGetMatch && method === "GET") {
      const parsed = parseSnapshotCodeInput(snapshotGetMatch[1]);
      if (!parsed) {
        return json({ ok: false, error: "\u65E0\u6548\u7684\u5FEB\u7167\u77ED\u7801\u683C\u5F0F" }, 400);
      }
      const row = dbGet(
        db,
        "SELECT code, kind, skin_type, payload_json, created_at FROM snapshots WHERE code = ? OR code = ? LIMIT 1",
        [parsed.withPrefix, parsed.bare]
      );
      if (!row) {
        return json({ ok: false, error: "\u672A\u627E\u5230\u5BF9\u5E94\u7684\u5206\u4EAB\u5FEB\u7167\u77ED\u7801" }, 404);
      }
      let payloadObj = {};
      try {
        const rawParsed = JSON.parse(String(row.payload_json ?? "{}"));
        if (rawParsed && typeof rawParsed === "object" && !Array.isArray(rawParsed)) {
          payloadObj = rawParsed;
        }
      } catch {
        payloadObj = {};
      }
      const skinType = String(payloadObj.skinType ?? row.skin_type ?? "").trim();
      const snapshot = {
        ...payloadObj,
        kind: String(payloadObj.kind ?? row.kind ?? "passport"),
        ...skinType ? { skinType } : {},
        code: String(row.code),
        createdAt: String(row.created_at ?? "")
      };
      return json({
        ok: true,
        snapshot,
        ...snapshot
      });
    }
    if (pathname === "/api/wishes" && method === "POST") {
      const clientHash = getClientHash(req);
      const body = req.json() ?? {};
      const rawQuery = String(body.query ?? body.keyword ?? body.q ?? "");
      const displayQuery = sanitizeDisplayText(rawQuery, 48).replace(/\s+/g, " ").trim();
      if (displayQuery.length < 1) {
        return json({ ok: false, error: "\u8BF7\u8F93\u5165\u9700\u8981\u8BB8\u613F\u6536\u5F55\u7684\u5355\u54C1\u6216\u6210\u5206\u540D\u79F0" }, 400);
      }
      const mod = moderateFields({ query: displayQuery });
      if (!mod.allowed) {
        logModeration(db, {
          source: "wishes",
          action: "blocked",
          category: mod.category,
          rule: mod.matchedRule,
          snippet: buildRedactedSnippet({ displayQuery }),
          clientHash
        });
        return json(
          {
            ok: false,
            code: "CONTENT_BLOCKED",
            category: mod.category,
            error: mod.reason ?? "\u8BB8\u613F\u8BCD\u5305\u542B\u8FDD\u89C4\u533B\u7597\u627F\u8BFA\u6216\u5FAE\u5546\u5F15\u6D41\u4FE1\u606F\uFF0C\u5DF2\u62E6\u622A",
            message: mod.reason ?? "\u8BB8\u613F\u8BCD\u5305\u542B\u8FDD\u89C4\u533B\u7597\u627F\u8BFA\u6216\u5FAE\u5546\u5F15\u6D41\u4FE1\u606F\uFF0C\u5DF2\u62E6\u622A"
          },
          400
        );
      }
      const normQuery = normalizeForModeration(displayQuery).normalized;
      if (!normQuery) {
        return json({ ok: false, error: "\u8BF7\u8F93\u5165\u6709\u6548\u7684\u5355\u54C1\u6216\u6210\u5206\u540D\u79F0" }, 400);
      }
      const existingQuery = dbGet(
        db,
        "SELECT norm_query, display_query, count, updated_at FROM missing_queries WHERE norm_query = ?",
        [normQuery]
      );
      const existingVote = dbGet(
        db,
        "SELECT norm_query FROM missing_query_votes WHERE norm_query = ? AND client_hash = ?",
        [normQuery, clientHash]
      );
      if (!existingQuery) {
        db.run(
          "INSERT INTO missing_queries (norm_query, display_query, count, updated_at) VALUES (?, ?, 1, CURRENT_TIMESTAMP)",
          [normQuery, displayQuery]
        );
        db.run(
          "INSERT OR IGNORE INTO missing_query_votes (norm_query, client_hash) VALUES (?, ?)",
          [normQuery, clientHash]
        );
      } else if (!existingVote) {
        db.run(
          "INSERT OR IGNORE INTO missing_query_votes (norm_query, client_hash) VALUES (?, ?)",
          [normQuery, clientHash]
        );
        db.run(
          "UPDATE missing_queries SET count = count + 1, updated_at = CURRENT_TIMESTAMP WHERE norm_query = ?",
          [normQuery]
        );
      }
      const updated = dbGet(
        db,
        "SELECT display_query, count, updated_at FROM missing_queries WHERE norm_query = ?",
        [normQuery]
      );
      return json(
        {
          ok: true,
          query: String(updated?.display_query ?? displayQuery),
          count: Number(updated?.count ?? 1),
          updatedAt: String(updated?.updated_at ?? ""),
          alreadyVoted: Boolean(existingVote)
        },
        existingQuery ? 200 : 201
      );
    }
    if (pathname === "/api/wishes/top" && method === "GET") {
      const rows = db.all(
        "SELECT display_query, count, updated_at FROM missing_queries ORDER BY count DESC, updated_at DESC LIMIT 12"
      );
      const items = rows.map((r) => ({
        query: String(r.display_query ?? ""),
        count: Number(r.count ?? 1),
        updatedAt: String(r.updated_at ?? "")
      }));
      return json({
        ok: true,
        items,
        wishes: items
      });
    }
    if (pathname === "/api/ai/ocr-inci" && method === "POST") {
      const clientHash = getClientHash(req);
      const body = req.json() ?? {};
      const imageHash = normalizeImageHash(body.imageHash);
      if (!imageHash) {
        return json(
          { ok: false, error: "\u65E0\u6548\u7684 imageHash\uFF08\u9700\u4E3A 16~64 \u4F4D\u5341\u516D\u8FDB\u5236\u6307\u7EB9\uFF09" },
          400
        );
      }
      const cachedRow = dbGet(
        db,
        "SELECT raw_inci, hit_count FROM ocr_cache WHERE image_hash = ?",
        [imageHash]
      );
      if (cachedRow && cachedRow.raw_inci) {
        db.run("UPDATE ocr_cache SET hit_count = hit_count + 1 WHERE image_hash = ?", [imageHash]);
        return json({
          ok: true,
          cached: true,
          rawInci: String(cachedRow.raw_inci),
          notice: "\u5DF2\u547D\u4E2D\u540C\u6B3E\u914D\u6599\u8868\u5171\u4EAB\u7F13\u5B58\uFF0C\u8BF7\u6838\u5BF9\u6587\u672C\u540E\u70B9\u51FB\u89E3\u6790"
        });
      }
      const visitorToken = extractBearerToken(req);
      if (!visitorToken) {
        return json(
          {
            ok: false,
            needAuth: true,
            error: "\u9996\u6B21\u8BC6\u522B\u8BE5\u914D\u6599\u8868\u9700\u6388\u6743\u8BBF\u5BA2 AI \u989D\u5EA6"
          },
          401
        );
      }
      const imageUrl = String(
        body.imageDataUrl ?? body.imageUrl ?? body.image ?? ""
      ).trim();
      if (!imageUrl) {
        return json(
          {
            ok: false,
            cached: false,
            error: "\u7F13\u5B58\u672A\u547D\u4E2D\uFF0C\u8BF7\u63D0\u4F9B\u914D\u6599\u8868\u538B\u7F29\u56FE\u7247\u6216\u901A\u8FC7\u540C\u6E90 /__oc_site_ai \u8BC6\u522B\u540E\u56DE\u5199"
          },
          404
        );
      }
      const messages = [
        { role: "system", content: OCR_SYSTEM_PROMPT },
        {
          role: "user",
          content: [
            {
              type: "text",
              text: "\u8BF7\u9010\u5B57\u63D0\u53D6\u56FE\u4E2D\u7684\u5316\u5986\u54C1\u6210\u5206\u8868\uFF08\u5168\u6210\u5206\uFF09\u3002\u4E25\u7981\u6309\u5546\u54C1\u540D\u76F2\u731C\u6216\u7F16\u9020\u672A\u62CD\u5230\u7684\u6210\u5206\uFF1B\u82E5\u56FE\u4E2D\u6CA1\u6709\u6210\u5206\u8868\u8BF7\u4EC5\u8F93\u51FA NO_INCI\u3002"
            },
            { type: "image_url", image_url: { url: imageUrl } }
          ]
        }
      ];
      let extractedRaw = "";
      if (typeof ctx.ai?.chat === "function") {
        const aiResult = await ctx.ai.chat({
          visitorToken,
          messages,
          stream: false
        });
        extractedRaw = String(
          aiResult?.choices?.[0]?.message?.content ?? aiResult?.content ?? aiResult?.text ?? ""
        );
      } else {
        const host = getHeader(req, "x-forwarded-host") || getHeader(req, "host");
        const proto = getHeader(req, "x-forwarded-proto") || "https";
        if (!host) {
          return json(
            {
              ok: false,
              cached: false,
              error: "\u5F53\u524D\u8FD0\u884C\u73AF\u5883\u8BF7\u7531\u6D4F\u89C8\u5668\u540C\u6E90\u76F4\u8C03 /__oc_site_ai \u63D0\u53D6\u540E\u56DE\u5199\u7F13\u5B58"
            },
            503
          );
        }
        const forwardRes = await fetch(`${proto}://${host}/__oc_site_ai/v1/chat/completions`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            Authorization: `Bearer ${visitorToken}`
          },
          body: JSON.stringify({ stream: false, messages })
        });
        if (forwardRes.status === 401 || forwardRes.status === 403) {
          return json(
            {
              ok: false,
              needAuth: true,
              error: "\u8BBF\u5BA2 AI \u6388\u6743\u65E0\u6548\u6216\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u767B\u5F55\u6388\u6743"
            },
            401
          );
        }
        if (!forwardRes.ok) {
          return json({ ok: false, error: "\u89C6\u89C9\u8BC6\u522B\u670D\u52A1\u6682\u65F6\u7E41\u5FD9\uFF0C\u8BF7\u7A0D\u540E\u91CD\u8BD5\u6216\u624B\u52A8\u7C98\u8D34" }, 502);
        }
        const forwardJson = await forwardRes.json();
        extractedRaw = String(forwardJson.choices?.[0]?.message?.content ?? "");
      }
      const cleaned = sanitizeDisplayText(
        extractedRaw.replace(/^```[a-z]*\n?/i, "").replace(/\n?```$/i, ""),
        OCR_INCI_MAX_CHARS
      );
      if (!cleaned || /^NO_INCI\b/i.test(cleaned)) {
        return json({
          ok: false,
          rawInci: "",
          notice: "\u56FE\u7247\u4E2D\u672A\u68C0\u6D4B\u5230\u53EF\u89C1\u7684\u5316\u5986\u54C1\u6210\u5206\u8868\uFF0C\u4E25\u7981\u51ED\u5546\u54C1\u540D\u76F2\u731C\u914D\u65B9\uFF0C\u8BF7\u91CD\u62CD\u914D\u6599\u8868\u6216\u624B\u52A8\u7C98\u8D34",
          error: "\u672A\u5728\u56FE\u7247\u4E2D\u8BC6\u522B\u5230\u5316\u5986\u54C1\u6210\u5206\u8868"
        });
      }
      const mod = moderateFields({ rawInci: cleaned });
      if (!mod.allowed) {
        logModeration(db, {
          source: "ocr_inci",
          action: "blocked",
          category: mod.category,
          rule: mod.matchedRule,
          snippet: buildRedactedSnippet({ rawInci: cleaned }),
          clientHash
        });
        return json(
          {
            ok: false,
            code: "CONTENT_BLOCKED",
            category: mod.category,
            error: mod.reason ?? "\u8BC6\u522B\u7ED3\u679C\u5305\u542B\u8FDD\u89C4\u533B\u7597\u627F\u8BFA\u6216\u5F15\u6D41\u4FE1\u606F\uFF0C\u5DF2\u88AB\u5B89\u5168\u62A4\u680F\u62E6\u622A",
            message: mod.reason ?? "\u8BC6\u522B\u7ED3\u679C\u5305\u542B\u8FDD\u89C4\u533B\u7597\u627F\u8BFA\u6216\u5F15\u6D41\u4FE1\u606F\uFF0C\u5DF2\u88AB\u5B89\u5168\u62A4\u680F\u62E6\u622A"
          },
          400
        );
      }
      db.run(
        `INSERT INTO ocr_cache (image_hash, raw_inci, hit_count)
         VALUES (?, ?, 1)
         ON CONFLICT(image_hash) DO UPDATE SET
           raw_inci = excluded.raw_inci,
           hit_count = hit_count + 1`,
        [imageHash, cleaned]
      );
      return json({
        ok: true,
        cached: false,
        rawInci: cleaned,
        notice: "\u5DF2\u63D0\u53D6\u914D\u6599\u8868\u6587\u5B57\uFF0C\u8BF7\u6838\u5BF9\u65E0\u8BEF\u540E\u70B9\u51FB\u89E3\u6790"
      });
    }
    if (pathname === "/api/ai/ocr-cache" && method === "POST") {
      const clientHash = getClientHash(req);
      const body = req.json() ?? {};
      const imageHash = normalizeImageHash(body.imageHash);
      if (!imageHash) {
        return json(
          { ok: false, error: "\u65E0\u6548\u7684 imageHash\uFF08\u9700\u4E3A 16~64 \u4F4D\u5341\u516D\u8FDB\u5236\u6307\u7EB9\uFF09" },
          400
        );
      }
      const rawText = String(body.rawInci ?? "").trim();
      if (!rawText || /^NO_INCI\b/i.test(rawText)) {
        return json({ ok: false, error: "\u6709\u6548\u6210\u5206\u8868\u6587\u672C\u4E0D\u80FD\u4E3A\u7A7A" }, 400);
      }
      if (rawText.length > OCR_INCI_MAX_CHARS) {
        return json(
          { ok: false, error: `\u6210\u5206\u8868\u6587\u672C\u957F\u5EA6\u4E0D\u80FD\u8D85\u8FC7 ${OCR_INCI_MAX_CHARS} \u5B57\u7B26` },
          400
        );
      }
      const cleaned = sanitizeDisplayText(rawText, OCR_INCI_MAX_CHARS);
      if (cleaned.length < 2) {
        return json({ ok: false, error: "\u6210\u5206\u8868\u6587\u672C\u8FC7\u77ED\uFF0C\u65E0\u6CD5\u5199\u5165\u7F13\u5B58" }, 400);
      }
      const mod = moderateFields({ rawInci: cleaned });
      if (!mod.allowed) {
        logModeration(db, {
          source: "ocr_cache",
          action: "blocked",
          category: mod.category,
          rule: mod.matchedRule,
          snippet: buildRedactedSnippet({ rawInci: cleaned }),
          clientHash
        });
        return json(
          {
            ok: false,
            code: "CONTENT_BLOCKED",
            category: mod.category,
            error: mod.reason ?? "\u6210\u5206\u8868\u6587\u672C\u5305\u542B\u8FDD\u89C4\u533B\u7597\u627F\u8BFA\u6216\u5F15\u6D41\u4FE1\u606F\uFF0C\u5DF2\u62D2\u7EDD\u7F13\u5B58",
            message: mod.reason ?? "\u6210\u5206\u8868\u6587\u672C\u5305\u542B\u8FDD\u89C4\u533B\u7597\u627F\u8BFA\u6216\u5F15\u6D41\u4FE1\u606F\uFF0C\u5DF2\u62D2\u7EDD\u7F13\u5B58"
          },
          400
        );
      }
      db.run(
        `INSERT INTO ocr_cache (image_hash, raw_inci, hit_count)
         VALUES (?, ?, 1)
         ON CONFLICT(image_hash) DO UPDATE SET
           raw_inci = excluded.raw_inci,
           hit_count = hit_count + 1`,
        [imageHash, cleaned]
      );
      return json(
        {
          ok: true,
          cached: true,
          imageHash,
          rawInci: cleaned
        },
        201
      );
    }
    if (pathname === "/api/state/init" && method === "POST") {
      const body = req.json() ?? {};
      let initialStateObj = {};
      let hasInitialState = false;
      if (body.state && typeof body.state === "object" && !Array.isArray(body.state)) {
        initialStateObj = body.state;
        hasInitialState = true;
      }
      const initialStateJson = hasInitialState ? JSON.stringify(initialStateObj) : "{}";
      if (Buffer.byteLength(initialStateJson, "utf8") > SYNC_STATE_MAX_BYTES) {
        return json({ ok: false, error: "\u540C\u6B65\u72B6\u6001\u6570\u636E\u8D85\u8FC7 64KB \u4E0A\u9650" }, 413);
      }
      const bearerToken = extractBearerToken(req);
      const providedSyncKey = getHeader(req, "x-sync-key").trim();
      if (bearerToken) {
        const verifiedSub = await verifyPlatformOauthSub(bearerToken);
        if (!verifiedSub) {
          return json(
            { ok: false, error: "\u4ECE\u7B80\u8D26\u53F7\u4EE4\u724C\u6838\u9A8C\u5931\u8D25\u6216\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u767B\u5F55\u6388\u6743" },
            401
          );
        }
        const existingBySub = dbGet(
          db,
          "SELECT id, sync_key_prefix, sync_key_hash, oauth_sub, state_json, updated_at FROM sync_vaults WHERE oauth_sub = ?",
          [verifiedSub]
        );
        if (existingBySub) {
          const existingId = Number(existingBySub.id);
          let activeSyncKey = "";
          if (providedSyncKey) {
            const check = verifySyncVaultByKey(db, providedSyncKey);
            if (check.ok && Number(check.vault.id) === existingId) {
              activeSyncKey = providedSyncKey.toLowerCase();
            }
          }
          if (!activeSyncKey) {
            const minted3 = mintHighEntropySyncKey();
            db.run(
              "UPDATE sync_vaults SET sync_key_prefix = ?, sync_key_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
              [minted3.syncKeyPrefix, minted3.syncKeyHash, existingId]
            );
            activeSyncKey = minted3.syncKey;
          }
          let storedState = {};
          try {
            storedState = JSON.parse(String(existingBySub.state_json ?? "{}"));
          } catch {
            storedState = {};
          }
          if (Object.keys(storedState).length === 0 && hasInitialState) {
            db.run(
              "UPDATE sync_vaults SET state_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
              [initialStateJson, existingId]
            );
            storedState = initialStateObj;
          }
          const refreshed = dbGet(db, "SELECT updated_at FROM sync_vaults WHERE id = ?", [
            existingId
          ]);
          return json({
            ok: true,
            syncKey: activeSyncKey,
            boundOauth: true,
            recovered: true,
            state: storedState,
            updatedAt: String(refreshed?.updated_at ?? existingBySub.updated_at ?? "")
          });
        }
        if (providedSyncKey) {
          const check = verifySyncVaultByKey(db, providedSyncKey);
          if (check.ok && !check.vault.oauth_sub) {
            const vaultId = Number(check.vault.id);
            let storedState = {};
            try {
              storedState = JSON.parse(String(check.vault.state_json ?? "{}"));
            } catch {
              storedState = {};
            }
            if (Object.keys(storedState).length === 0 && hasInitialState) {
              storedState = initialStateObj;
            }
            db.run(
              "UPDATE sync_vaults SET oauth_sub = ?, state_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
              [verifiedSub, JSON.stringify(storedState), vaultId]
            );
            const refreshed = dbGet(db, "SELECT updated_at FROM sync_vaults WHERE id = ?", [
              vaultId
            ]);
            return json({
              ok: true,
              syncKey: providedSyncKey.toLowerCase(),
              boundOauth: true,
              recovered: false,
              state: storedState,
              updatedAt: String(refreshed?.updated_at ?? "")
            });
          }
        }
        const minted2 = mintHighEntropySyncKey();
        const ins2 = db.run(
          "INSERT INTO sync_vaults (sync_key_prefix, sync_key_hash, oauth_sub, state_json) VALUES (?, ?, ?, ?)",
          [minted2.syncKeyPrefix, minted2.syncKeyHash, verifiedSub, initialStateJson]
        );
        const created2 = dbGet(db, "SELECT updated_at FROM sync_vaults WHERE id = ?", [
          Number(ins2.lastInsertRowid)
        ]);
        return json(
          {
            ok: true,
            syncKey: minted2.syncKey,
            boundOauth: true,
            recovered: false,
            state: initialStateObj,
            updatedAt: String(created2?.updated_at ?? "")
          },
          201
        );
      }
      const minted = mintHighEntropySyncKey();
      const ins = db.run(
        "INSERT INTO sync_vaults (sync_key_prefix, sync_key_hash, oauth_sub, state_json) VALUES (?, ?, NULL, ?)",
        [minted.syncKeyPrefix, minted.syncKeyHash, initialStateJson]
      );
      const created = dbGet(db, "SELECT updated_at FROM sync_vaults WHERE id = ?", [
        Number(ins.lastInsertRowid)
      ]);
      return json(
        {
          ok: true,
          syncKey: minted.syncKey,
          boundOauth: false,
          state: initialStateObj,
          updatedAt: String(created?.updated_at ?? "")
        },
        201
      );
    }
    if (pathname === "/api/state" && method === "GET") {
      const syncKey = getHeader(req, "x-sync-key");
      const verified = verifySyncVaultByKey(db, syncKey);
      if (!verified.ok) {
        return json({ ok: false, error: verified.error }, verified.status);
      }
      let parsedState = {};
      try {
        const raw = JSON.parse(String(verified.vault.state_json ?? "{}"));
        if (raw && typeof raw === "object" && !Array.isArray(raw)) {
          parsedState = raw;
        }
      } catch {
        parsedState = {};
      }
      return json({
        ok: true,
        state: parsedState,
        updatedAt: String(verified.vault.updated_at ?? ""),
        boundOauth: Boolean(verified.vault.oauth_sub)
      });
    }
    if (pathname === "/api/state" && method === "PUT") {
      const syncKey = getHeader(req, "x-sync-key");
      const verified = verifySyncVaultByKey(db, syncKey);
      if (!verified.ok) {
        return json({ ok: false, error: verified.error }, verified.status);
      }
      const body = req.json();
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return json({ ok: false, error: "\u8BF7\u63D0\u4F9B\u6709\u6548\u7684 JSON \u72B6\u6001\u5BF9\u8C61" }, 400);
      }
      const rawState = "state" in body && Object.keys(body).length === 1 && body.state && typeof body.state === "object" && !Array.isArray(body.state) ? body.state : body;
      const serialized = JSON.stringify(rawState);
      if (Buffer.byteLength(serialized, "utf8") > SYNC_STATE_MAX_BYTES) {
        return json({ ok: false, error: "\u540C\u6B65\u72B6\u6001\u6570\u636E\u4E0D\u80FD\u8D85\u8FC7 64KB" }, 413);
      }
      const vaultId = Number(verified.vault.id);
      db.run(
        "UPDATE sync_vaults SET state_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        [serialized, vaultId]
      );
      const updated = dbGet(db, "SELECT updated_at FROM sync_vaults WHERE id = ?", [vaultId]);
      return json({
        ok: true,
        state: rawState,
        updatedAt: String(updated?.updated_at ?? "")
      });
    }
    if (pathname === "/api/treehole/my-status" && method === "POST") {
      const body = req.json() ?? {};
      const rawIds = Array.isArray(body.postIds) ? body.postIds : [];
      const postIds = Array.from(
        new Set(
          rawIds.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)
        )
      ).slice(0, 50);
      if (postIds.length === 0) {
        return json({ ok: true, posts: [], items: [] });
      }
      const placeholders = postIds.map(() => "?").join(",");
      const rows = db.all(
        `SELECT id, title, board, reply_count, likes_count, status
         FROM treehole_posts
         WHERE id IN (${placeholders})`,
        postIds
      );
      const posts = rows.map((r) => ({
        id: Number(r.id),
        title: String(r.title ?? ""),
        board: String(r.board ?? ""),
        replyCount: Number(r.reply_count ?? 0),
        likesCount: Number(r.likes_count ?? 0),
        status: String(r.status ?? "published")
      }));
      return json({
        ok: true,
        posts,
        items: posts
      });
    }
    if (pathname === "/api/treehole/weekly-pk" && method === "GET") {
      const clientHash = getClientHash(req);
      const requestedPollId = getQueryParam(req, "pollId").trim();
      const requestedSkin = sanitizeDisplayText(
        getQueryParam(req, "skinType") || getQueryParam(req, "skinCode") || getQueryParam(req, "skin"),
        16
      );
      const meta = resolveWeeklyPkPollMeta(requestedPollId);
      const poll = buildWeeklyPkPollDto(db, meta, clientHash, requestedSkin);
      return json({
        ok: true,
        poll,
        ...poll
      });
    }
    if (pathname === "/api/treehole/weekly-pk/vote" && method === "POST") {
      const clientHash = getClientHash(req);
      const body = req.json() ?? {};
      const choiceRaw = String(body.choice ?? "").trim().toLowerCase();
      if (choiceRaw !== "a" && choiceRaw !== "b") {
        return json({ ok: false, error: "\u8BF7\u9009\u62E9\u6709\u6548\u7684\u7AD9\u961F\u9009\u9879\uFF08a \u6216 b\uFF09" }, 400);
      }
      const skinType = sanitizeDisplayText(
        String(body.skinType ?? body.skinCode ?? ""),
        16
      ).toUpperCase();
      const tag = sanitizeDisplayText(String(body.tag ?? ""), 24);
      if (tag) {
        const mod = moderateFields({ tag });
        if (!mod.allowed) {
          logModeration(db, {
            source: "weekly_pk_tag",
            action: "blocked",
            category: mod.category,
            rule: mod.matchedRule,
            snippet: buildRedactedSnippet({ tag }),
            clientHash
          });
          return json(
            {
              ok: false,
              code: "CONTENT_BLOCKED",
              category: mod.category,
              error: mod.reason ?? "\u5FEB\u6377\u6807\u7B7E\u672A\u901A\u8FC7\u5185\u5BB9\u5BA1\u6838"
            },
            400
          );
        }
      }
      const meta = resolveWeeklyPkPollMeta(
        typeof body.pollId === "string" ? body.pollId : void 0
      );
      db.run(
        `INSERT INTO weekly_pk_votes (poll_id, client_hash, choice, skin_type, tag)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(poll_id, client_hash) DO UPDATE SET
           choice = excluded.choice,
           skin_type = CASE WHEN excluded.skin_type != '' THEN excluded.skin_type ELSE weekly_pk_votes.skin_type END,
           tag = excluded.tag,
           created_at = CURRENT_TIMESTAMP`,
        [meta.pollId, clientHash, choiceRaw, skinType, tag]
      );
      const poll = buildWeeklyPkPollDto(db, meta, clientHash, skinType);
      return json({
        ok: true,
        poll,
        ...poll
      });
    }
    if (pathname === "/api/ai/models" && method === "GET") {
      const refreshVal = getQueryParam(req, "refresh").trim().toLowerCase();
      const forceRefresh = refreshVal === "1" || refreshVal === "true";
      const payload = await fetchPlatformModelsPayload({ forceRefresh });
      return json(payload);
    }
    if (pathname === "/api/ai/log" && method === "POST") {
      const clientHash = getClientHash(req);
      const body = req.json() ?? {};
      const syncKey = getHeader(req, "x-sync-key").trim();
      let vaultId = null;
      if (syncKey) {
        const verified = verifySyncVaultByKey(db, syncKey);
        if (verified.ok) {
          vaultId = Number(verified.vault.id);
        }
      }
      const charsInParsed = parseNonNegativeInt(body.charsIn ?? body.chars_in, 0);
      if (!charsInParsed.ok) {
        return json({ ok: false, error: "charsIn \u5FC5\u987B\u4E3A\u975E\u8D1F\u6574\u6570" }, 400);
      }
      const charsOutParsed = parseNonNegativeInt(body.charsOut ?? body.chars_out, 0);
      if (!charsOutParsed.ok) {
        return json({ ok: false, error: "charsOut \u5FC5\u987B\u4E3A\u975E\u8D1F\u6574\u6570" }, 400);
      }
      const tokensParsed = parseNonNegativeInt(body.estimatedTokens ?? body.estimated_tokens, 0);
      if (!tokensParsed.ok) {
        return json({ ok: false, error: "estimatedTokens \u5FC5\u987B\u4E3A\u975E\u8D1F\u6574\u6570" }, 400);
      }
      const charsIn = charsInParsed.value;
      const charsOut = charsOutParsed.value;
      const estimatedTokens = tokensParsed.value > 0 ? tokensParsed.value : Math.max(1, Math.ceil((charsIn + charsOut) * 0.65));
      const mode = normalizeAiMode(body.mode);
      const model = sanitizeDisplayText(String(body.model ?? "platform-default"), 120) || "platform-default";
      const rawChannel = String(body.channel ?? "sso").trim().toLowerCase();
      const channel = rawChannel === "custom" ? "custom" : "sso";
      const costX = parseOptionalCostX(body.costX ?? body.cost_x);
      const res = db.run(
        `INSERT INTO ai_usage_logs (
          client_hash, vault_id, mode, model, channel, chars_in, chars_out, estimated_tokens, cost_x
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [clientHash, vaultId, mode, model, channel, charsIn, charsOut, estimatedTokens, costX]
      );
      return json({
        ok: true,
        id: Number(res.lastInsertRowid),
        estimatedTokens
      });
    }
    if (pathname === "/api/ai/stats" && method === "GET") {
      const agg = dbGet(
        db,
        `SELECT
          COUNT(*) AS total_calls,
          COALESCE(SUM(estimated_tokens), 0) AS total_tokens
         FROM ai_usage_logs`
      );
      const topRows = db.all(
        `SELECT
          model,
          COUNT(*) AS calls,
          COALESCE(SUM(estimated_tokens), 0) AS estimated_tokens
         FROM ai_usage_logs
         GROUP BY model
         ORDER BY calls DESC, estimated_tokens DESC, model ASC
         LIMIT 5`
      );
      const topModels = topRows.map((r) => ({
        model: String(r.model ?? ""),
        calls: Number(r.calls ?? 0),
        estimatedTokens: Number(r.estimated_tokens ?? 0)
      }));
      const syncKey = getHeader(req, "x-sync-key").trim();
      let vaultStats = null;
      if (syncKey) {
        const verified = verifySyncVaultByKey(db, syncKey);
        if (verified.ok) {
          const vaultId = Number(verified.vault.id);
          const vAgg = dbGet(
            db,
            `SELECT
              COUNT(*) AS vault_calls,
              COALESCE(SUM(estimated_tokens), 0) AS vault_tokens
             FROM ai_usage_logs
             WHERE vault_id = ?`,
            [vaultId]
          );
          vaultStats = {
            myVaultCalls: Number(vAgg?.vault_calls ?? 0),
            myVaultTokens: Number(vAgg?.vault_tokens ?? 0)
          };
        }
      }
      return json({
        ok: true,
        totalCalls: Number(agg?.total_calls ?? 0),
        totalEstimatedTokens: Number(agg?.total_tokens ?? 0),
        topModels,
        ...vaultStats ?? {}
      });
    }
    if (pathname === "/api/ai/notes" && method === "GET") {
      const verified = verifySyncVaultByKey(db, getHeader(req, "x-sync-key"));
      if (!verified.ok) {
        return json({ ok: false, error: verified.error }, 403);
      }
      const vaultId = Number(verified.vault.id);
      const rows = db.all(
        `SELECT id, mode, model, title, prompt, answer, reasoning, skin_type,
                chars_in, chars_out, estimated_tokens, cost_x, created_at
         FROM ai_consult_notes
         WHERE vault_id = ?
         ORDER BY id DESC
         LIMIT ?`,
        [vaultId, AI_NOTES_MAX_PER_VAULT]
      );
      return json({
        ok: true,
        notes: rows.map(formatAiConsultNote)
      });
    }
    if (pathname === "/api/ai/notes" && method === "POST") {
      const clientHash = getClientHash(req);
      const verified = verifySyncVaultByKey(db, getHeader(req, "x-sync-key"));
      if (!verified.ok) {
        return json({ ok: false, error: verified.error }, 403);
      }
      const vaultId = Number(verified.vault.id);
      const body = req.json() ?? {};
      const mode = normalizeAiMode(body.mode);
      const model = sanitizeDisplayText(String(body.model ?? "platform-default"), 120) || "platform-default";
      const rawTitle = String(body.title ?? "");
      const rawPrompt = String(body.prompt ?? "");
      const rawAnswer = String(body.answer ?? body.content ?? "");
      const rawReasoning = String(body.reasoning ?? "");
      const skinType = sanitizeDisplayText(
        String(body.skinType ?? body.skin_type ?? ""),
        24
      ).toUpperCase();
      const rawPayloadBytes = Buffer.byteLength(
        JSON.stringify({
          mode,
          model,
          title: rawTitle,
          prompt: rawPrompt,
          answer: rawAnswer,
          reasoning: rawReasoning,
          skinType
        }),
        "utf8"
      );
      if (rawPayloadBytes > AI_NOTE_MAX_BYTES) {
        return json({ ok: false, error: "\u5355\u6761 AI \u62A4\u80A4\u65B9\u6848\u7B14\u8BB0\u4E0D\u80FD\u8D85\u8FC7 32KB" }, 413);
      }
      const title = sanitizeDisplayText(rawTitle, 200) || "AI \u5FAA\u8BC1\u62A4\u80A4\u65B9\u6848\u7B14\u8BB0";
      const prompt = sanitizeDisplayText(rawPrompt, 16e3);
      const answer = sanitizeDisplayText(rawAnswer, 32e3);
      const reasoning = sanitizeDisplayText(rawReasoning, 16e3);
      if (!answer) {
        return json({ ok: false, error: "\u65B9\u6848\u7B14\u8BB0\u6B63\u6587 answer \u4E0D\u80FD\u4E3A\u7A7A" }, 400);
      }
      const mod = moderateFields({ title, prompt, answer });
      if (!mod.allowed) {
        logModeration(db, {
          source: "ai_consult_notes",
          action: "blocked",
          category: mod.category,
          rule: mod.matchedRule,
          snippet: buildRedactedSnippet({ title, prompt, answer }),
          clientHash
        });
        return json(
          {
            ok: false,
            code: "CONTENT_BLOCKED",
            category: mod.category,
            error: mod.reason ?? "\u7B14\u8BB0\u5185\u5BB9\u5305\u542B\u8FDD\u89C4\u4FE1\u606F\uFF0C\u5DF2\u88AB\u5B89\u5168\u5BA1\u6838\u62E6\u622A",
            message: mod.reason ?? "\u7B14\u8BB0\u5185\u5BB9\u5305\u542B\u8FDD\u89C4\u4FE1\u606F\uFF0C\u5DF2\u88AB\u5B89\u5168\u5BA1\u6838\u62E6\u622A"
          },
          400
        );
      }
      const charsInParsed = parseNonNegativeInt(
        body.charsIn ?? body.chars_in,
        prompt.length
      );
      if (!charsInParsed.ok) {
        return json({ ok: false, error: "charsIn \u5FC5\u987B\u4E3A\u975E\u8D1F\u6574\u6570" }, 400);
      }
      const charsOutParsed = parseNonNegativeInt(
        body.charsOut ?? body.chars_out,
        answer.length
      );
      if (!charsOutParsed.ok) {
        return json({ ok: false, error: "charsOut \u5FC5\u987B\u4E3A\u975E\u8D1F\u6574\u6570" }, 400);
      }
      const tokensParsed = parseNonNegativeInt(
        body.estimatedTokens ?? body.estimated_tokens,
        0
      );
      if (!tokensParsed.ok) {
        return json({ ok: false, error: "estimatedTokens \u5FC5\u987B\u4E3A\u975E\u8D1F\u6574\u6570" }, 400);
      }
      const charsIn = charsInParsed.value;
      const charsOut = charsOutParsed.value;
      const estimatedTokens = tokensParsed.value > 0 ? tokensParsed.value : Math.max(1, Math.ceil((charsIn + charsOut) * 0.65));
      const costX = parseOptionalCostX(body.costX ?? body.cost_x);
      const ins = db.run(
        `INSERT INTO ai_consult_notes (
          vault_id, mode, model, title, prompt, answer, reasoning, skin_type,
          chars_in, chars_out, estimated_tokens, cost_x
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          vaultId,
          mode,
          model,
          title,
          prompt,
          answer,
          reasoning,
          skinType,
          charsIn,
          charsOut,
          estimatedTokens,
          costX
        ]
      );
      const insertedId = Number(ins.lastInsertRowid);
      db.run(
        `DELETE FROM ai_consult_notes
         WHERE vault_id = ?
           AND id NOT IN (
             SELECT id FROM ai_consult_notes
             WHERE vault_id = ?
             ORDER BY id DESC
             LIMIT ?
           )`,
        [vaultId, vaultId, AI_NOTES_MAX_PER_VAULT]
      );
      const row = dbGet(
        db,
        `SELECT id, mode, model, title, prompt, answer, reasoning, skin_type,
                chars_in, chars_out, estimated_tokens, cost_x, created_at
         FROM ai_consult_notes
         WHERE id = ? AND vault_id = ?`,
        [insertedId, vaultId]
      );
      const note = row ? formatAiConsultNote(row) : {
        id: insertedId,
        mode,
        model,
        title,
        prompt,
        answer,
        reasoning,
        skinType,
        charsIn,
        charsOut,
        estimatedTokens,
        costX,
        createdAt: (/* @__PURE__ */ new Date()).toISOString()
      };
      return json({ ok: true, note });
    }
    const aiNoteDeleteMatch = /^\/api\/ai\/notes\/(\d+)$/.exec(pathname);
    if (aiNoteDeleteMatch && method === "DELETE") {
      const verified = verifySyncVaultByKey(db, getHeader(req, "x-sync-key"));
      if (!verified.ok) {
        return json({ ok: false, error: verified.error }, 403);
      }
      const vaultId = Number(verified.vault.id);
      const noteId = Number(aiNoteDeleteMatch[1]);
      if (!Number.isSafeInteger(noteId) || noteId <= 0) {
        return json({ ok: false, error: "\u65E0\u6548\u7684\u7B14\u8BB0 ID" }, 400);
      }
      const existing = dbGet(
        db,
        "SELECT id, vault_id FROM ai_consult_notes WHERE id = ?",
        [noteId]
      );
      if (!existing) {
        return json({ ok: false, error: "\u672A\u627E\u5230\u5BF9\u5E94\u7684 AI \u65B9\u6848\u7B14\u8BB0" }, 404);
      }
      if (Number(existing.vault_id) !== vaultId) {
        return json({ ok: false, error: "\u65E0\u6743\u5220\u9664\u5176\u4ED6\u91D1\u5E93\u7684\u65B9\u6848\u7B14\u8BB0" }, 403);
      }
      db.run("DELETE FROM ai_consult_notes WHERE id = ? AND vault_id = ?", [noteId, vaultId]);
      return json({ ok: true, deleted: true, id: noteId });
    }
    return json({ ok: false, error: "Not found" }, 404);
  } catch (err) {
    schemaInitialized = false;
    return json(
      { ok: false, error: err instanceof Error ? err.message : "Internal server error" },
      500
    );
  }
}
export {
  config,
  handler as default
};
