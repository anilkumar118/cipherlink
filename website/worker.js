// 0xCipherLink Web: send files through your own free Cloudflare Worker.
//
// Files are locked (encrypted) inside the browser. This server only stores scrambled
// bytes, and the key is the part of the link after "#", which browsers never send here.
//
// The Worker needs two things in its settings:
//   a KV namespace binding called  FILES
//   a Secret called                UPLOAD_CODE   (12 characters or more)
//
// Sending needs a sign-in with e-mail and password. The owner types any e-mail address and
// the upload code. To let somebody else send, add a Secret called USER_theirname holding
// their-email:their-password (password of 8 characters or more). Delete that Secret to
// stop them. Receiving needs no sign-in. No e-mail is ever sent.

const CHUNK = 8 * 1024 * 1024;          // file bytes in one stored piece
const MAX_BYTES = 100 * 1024 * 1024;    // largest single send
const MAX_PIECES = Math.ceil(MAX_BYTES / CHUNK);
const TAG = 16;                         // AES-GCM adds this to every piece
const MAX_INFO = 256 * 1024;            // the locked list of file names
const TTLS = [3600, 86400, 604800];     // 1 hour, 1 day, 7 days
const MIN_CODE = 12;
const MIN_PASSWORD = 8;                 // for the extra accounts
const MAX_TRIES = 5;                    // wrong upload codes from one address
const BLOCK_SECONDS = 15 * 60;
const ID = /^[A-Za-z0-9_-]{22}$/;

const HEADERS = {
  "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; " +
    "connect-src 'self'; img-src 'self' data:; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "X-Robots-Tag": "noindex",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Strict-Transport-Security": "max-age=31536000",
  "Cache-Control": "no-store",
};

const reply = (status, body, type) =>
  new Response(body, {status, headers: {...HEADERS, "Content-Type": type}});
const json = (status, data) => reply(status, JSON.stringify(data), "application/json");
const fail = (status, error) => json(status, {error});

async function sha256(data) {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

function same(a, b) {  // takes the same time whether or not they match
  let different = a.length ^ b.length;
  for (let i = 0; i < a.length; i++) different |= a[i] ^ b[i];
  return different === 0;
}

// ------------------------------------------------------- the upload code

const tries = new Map();   // address -> {count, until}
let marks = 0;

// One IPv6 user has a huge block of addresses, so the whole block is counted as one.
function caller(request) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  if (!ip.includes(":") || ip.includes(".")) return ip;
  const [head, tail] = ip.split("::");
  const parts = head ? head.split(":") : [];
  if (tail !== undefined) {
    const end = tail ? tail.split(":") : [];
    while (parts.length + end.length < 8) parts.push("0");
    parts.push(...end);
  }
  return parts.slice(0, 4).map(part => parseInt(part, 16).toString(16)).join(":");
}

// "given" is the upload code itself (the desktop app) or "email:password" (the sign-in).
// Returns "yes", "no", or "short" for a right password that is too short to be allowed.
async function judge(given, env) {
  const code = await sha256(env.UPLOAD_CODE);
  if (same(await sha256(given), code)) return "yes";
  const colon = given.indexOf(":");
  const email = given.slice(0, Math.max(colon, 0)).trim().toLowerCase();
  if (!email.includes("@")) return "no";
  const password = await sha256(given.slice(colon + 1));
  if (same(password, code)) return "yes";   // the owner
  let wanted = "";
  for (const key of Object.keys(env)) {
    if (!key.toUpperCase().startsWith("USER_") || typeof env[key] !== "string") continue;
    const at = env[key].indexOf(":");
    if (at > 0 && env[key].slice(0, at).trim().toLowerCase() === email)
      wanted = env[key].slice(at + 1).trim();
  }
  // compared even when there is no such e-mail, so both answers take as long
  const right = same(password, await sha256(wanted || crypto.randomUUID()));
  if (!right || !wanted) return "no";
  return wanted.length >= MIN_PASSWORD ? "yes" : "short";
}

// Returns 200 (right), 403 (wrong), 429 (blocked for a while) or 503 (password too short).
async function checkCode(request, env) {
  // No code at all is not a guess. (Other websites cannot send this header from your
  // browser, so they cannot get you blocked.)
  if (!request.headers.has("X-Upload-Code")) return 403;
  const address = caller(request);
  const mark = "block/" + Array.from(await sha256(address), b => b.toString(16)).join("");
  const marked = await env.FILES.get(mark);

  let given = "";
  try { given = decodeURIComponent(request.headers.get("X-Upload-Code") || ""); } catch (e) {}
  const verdict = await judge(given, env);

  // Nothing waits between here and the answer, so guesses sent all at once are
  // judged one by one. Once blocked, right and wrong codes get the same answer.
  let entry = tries.get(address);
  if (!entry || (entry.until && entry.until <= Date.now())) {
    if (tries.size > 5000) tries.clear();
    entry = {count: 0, until: 0};
    tries.set(address, entry);
  }
  if (marked || entry.count >= MAX_TRIES) return 429;
  if (verdict !== "no") {
    entry.count = 0;
    return verdict === "yes" ? 200 : 503;
  }
  entry.count++;
  if (entry.count >= MAX_TRIES) {
    entry.until = Date.now() + BLOCK_SECONDS * 1000;
    if (marks++ < 50) {   // limited, so guessers cannot use up the day's free writes
      try { await env.FILES.put(mark, "1", {expirationTtl: BLOCK_SECONDS}); } catch (e) {}
    }
  }
  await new Promise(done => setTimeout(done, 1000));
  return 403;
}

// ------------------------------------------------------- the API

const isPiece = name => /^(0|[1-9]\d?)$/.test(name) && Number(name) < MAX_PIECES;

async function removeAll(env, id, pieces) {
  await env.FILES.delete(id + "/info");   // first, so the link stops working at once
  await env.FILES.delete(id + "/rule");
  for (let i = 0; i < pieces; i++) await env.FILES.delete(id + "/" + i);
}

function pieceCount(url) {
  const text = url.searchParams.get("pieces");
  const pieces = text === null ? MAX_PIECES : Number(text);
  return Number.isInteger(pieces) && pieces >= 0 && pieces <= MAX_PIECES ? pieces : null;
}

async function api(request, env, url) {
  if (!env.FILES) return fail(503, "Setup is not finished: add a KV binding called FILES.");
  const [kind, id, name, extra] = url.pathname.split("/").slice(2);
  const method = request.method;
  const known = kind === "t" && ID.test(id || "") && extra === undefined;

  // Anyone who has the link may read. All the server can give them is scrambled bytes.
  if (method === "GET" && known && name !== undefined && (name === "info" || isPiece(name))) {
    const value = await env.FILES.get(id + "/" + name, "stream");
    return value ? reply(200, value, "application/octet-stream") : fail(404, "Not found");
  }

  // "Delete after the first download": only someone who could open the files knows the token.
  if (method === "POST" && known && name === "burn") {
    const rule = await env.FILES.get(id + "/rule", "arrayBuffer");
    if (!rule) return fail(404, "Not found");
    const token = request.headers.get("X-Burn") || "";
    if (!same(await sha256(token), new Uint8Array(rule))) return fail(403, "Not allowed");
    const pieces = pieceCount(url);
    if (pieces === null) return fail(400, "Invalid request");
    try { await removeAll(env, id, pieces); }
    catch (error) { return fail(507, "Could not delete now."); }
    return json(200, {ok: true});
  }

  // Everything below changes what is stored, so it needs the upload code.
  if (!env.UPLOAD_CODE || env.UPLOAD_CODE.length < MIN_CODE)
    return fail(503, "Setup is not finished: add a Secret called UPLOAD_CODE with 12 or more characters.");
  const verdict = await checkCode(request, env);
  if (verdict === 429) return fail(429, "Too many wrong codes. Wait 15 minutes and try again.");
  if (verdict === 503)
    return fail(503, "This account's password is too short. The owner must use 8 or more characters.");
  if (verdict !== 200) return fail(403, "Wrong upload code.");
  if (method === "POST" && kind === "signin") return json(200, {ok: true});

  const now = Math.floor(Date.now() / 1000);
  if (method === "POST" && kind === "start") {
    const ttl = Number(url.searchParams.get("ttl"));
    // "padding" tells the app that this page can open uploads stretched to hide their size
    return TTLS.includes(ttl) ? json(200, {until: now + ttl, padding: true}) : fail(400, "Invalid time");
  }
  if (!known) return fail(404, "Not found");

  if (method === "PUT" && name !== undefined && (name === "info" || name === "rule" || isPiece(name))) {
    const until = Number(url.searchParams.get("until"));
    if (!Number.isInteger(until) || until <= now + 60 || until > now + TTLS[TTLS.length - 1])
      return fail(400, "Invalid time");
    const limit = name === "info" ? MAX_INFO : name === "rule" ? 32 : CHUNK + TAG;
    if (Number(request.headers.get("Content-Length")) > limit) return fail(413, "Piece too large");
    const data = await request.arrayBuffer();
    if (!data.byteLength || data.byteLength > limit) return fail(413, "Piece too large");
    try {
      await env.FILES.put(id + "/" + name, data, {expiration: until});  // deletes itself
    } catch (error) {
      return fail(507, "Could not store the file. The free space, or today's free limit, is full.");
    }
    return json(200, {ok: true});
  }

  if (method === "DELETE" && name === undefined) {
    const pieces = pieceCount(url);
    if (pieces === null) return fail(400, "Invalid request");
    try { await removeAll(env, id, pieces); }
    catch (error) {
      return fail(507, "Could not delete now. The files will still delete themselves on time.");
    }
    return json(200, {ok: true});
  }
  return fail(404, "Not found");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) return api(request, env, url);
    if (request.method === "GET") {
      if (url.pathname === "/") return reply(200, PAGE, "text/html; charset=utf-8");
      if (url.pathname === "/style.css") return reply(200, STYLE, "text/css; charset=utf-8");
      if (url.pathname === "/app.js") return reply(200, SCRIPT, "text/javascript; charset=utf-8");
      if (url.pathname === "/manifest.webmanifest")
        return reply(200, MANIFEST, "application/manifest+json");
      if (Object.hasOwn(ICONS, url.pathname))
        return reply(200, Uint8Array.from(atob(ICONS[url.pathname]), c => c.charCodeAt(0)), "image/png");
    }
    return reply(404, "Not found", "text/plain");
  },
};

// -------------------------------------------- "Add to Home screen" on a phone

const MANIFEST = JSON.stringify({
  name: "0xCipherLink", short_name: "CipherLink", id: "/", start_url: "/", scope: "/",
  display: "standalone", background_color: "#0b0e14", theme_color: "#0b0e14",
  icons: [192, 512].flatMap(size => ["any", "maskable"].map(purpose =>
    ({src: "/icon-" + size + ".png", sizes: size + "x" + size, type: "image/png", purpose}))),
});

const ICONS = {
  "/icon-192.png":
    "iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAMAAABlApw1AAAAwFBMVEUjzGEixV4gtlgTPScSMyQSMiMSMSMRMSMR" +
    "MCIQMCIRLyIQLyIQLyARLiIRLiEQLiERLSERLCEQLCEQKyAQKiAQKR8QKB8QJx8PJx8PJh4PJR4OJh4PJB0PIx0O" +
    "JB0PIhwOIRwOIBwOHxsOHhsOHRoOHBoOGxoNGxkNGhkNGRkNGBgLGBINFxgNFhcMFhcMFRcLFhENFBcMFBcLFBAM" +
    "ExcMExYNEhYMEhcMEhYLEw8MERULERULEBUKEA4LDxQLDRO3h8slAAAFt0lEQVR42u3af3ObNhgHcCGxpemapAUE" +
    "NoNgftgGjDc3WbYkm+P3/64qnFxqsGMjCWE09L3rH77ThefDg0AFAV3yAAVQAAVQAAXgAvwieRRAAQYP+FXygAvJ" +
    "owAKwAv4JHkUQAEGD/gseRRAAQYPuJI88gOuJY8CnB3wVfIogAIMHvBN8ijA2QGGwNxclevFqyuRxxAFuLkx8NgP" +
    "QpLAH+PytyCAKSCGYfmhq6NtIPmnO2GADUPEsYCI8t3wNwQh1MBbNPID6YEvggDaL9/3SPVl2TshP4nBCdontA24" +
    "cX1UnnptP8SAnNa70C7AMEMED1b/TiBzoV2A1WIMd4y0D8t/I3wOjDaP2SbACMjp106ENCEy+gkwwgb1E4GGQqOP" +
    "ACNGoEH9JQHFRv8AZf1aw7QpALidGFHz+l8FLR24JYAZII0mgMzkPgEs59uB+Qvec4CAfLNHADPcr79cAb0t5w48" +
    "mgG0e9QBc38Cl0sfO0rCIAjj2EX7N1iAklYuImDzBzvXtfrI2dengW2Z5X3CNLGffN0nIN9q4eBtAMxprQHkaTtz" +
    "TbxDNJ2pXkfCuCcAPP4Ea6U5wW75r0ovqvcABVYvAPUGABg6Byqz8N64pB8AG1dOLYC+c7AwbCW1HiAP8wMc3uDa" +
    "LQhe+PjwSNvxq1Q0s7gPzw+wprWqph9WhUNUvYYCuwcAx94FkAmAj2Bn1YsI+fbZAXZ1FUSeT0cAtl8fbJ0dYCWo" +
    "0gDPbn69ATjF3IAxZ3DlqiDzEh8bbU+r3MjmPT43YBRXAfHo6PCJXpnF2D0/INgFQN0/Md6rDL/0R2cGjDxjpyIA" +
    "T9Uzqj7MUHh2gH8BKxf1iYJwWr3iIm6Ay5dxcAmrF/Xx7E8ZzgLaBljeifEKoAB9A3h8cYMv1UnsnxifVAHJmLMA" +
    "BVCAwQN8vnjhTQVgByfGV/9DgKYuZwHDBnhkNe9TPgeivcWc650J4LnhrMiWXgUQF/nRZM9VwDP5E5HrngHgjePM" +
    "QNsdBZW3QqdTG052Usxm7F0AAUN8P3CD/HVDQe3NPziZ/eEaeRccu+VfZQgTIAjcmQM1oLUU8vlbL1y2StgAbtbo" +
    "kzAFAaLC6w7gpUhrtf7tfM7drgB+cg3brr8UZF5nAAH1l8uQsBuAXyAB9Zct+O5104EYCgFo0IgZABPa3OZiGlC2" +
    "YHlLXQ4DYCkMADMGQEibSQqFAUbRhLYcasAkHosCkFelaRcAA4qqnzwKugCYkgOSngEiyoRTC1IsMz/aLvTRemhC" +
    "W49IQLnQ324XAnICALxdbzNvunbtGQCt16ttntZ6syb0CgDQerG6f81irUvXAQDXi/v3LNaNlh9MgJgy0Qw36sCX" +
    "9eon4P5p0WhXMipC2noEAUgDduu/XzVqQZ8A6H8H0IcBWNIDEtqkI4GX0DKiLUcUYG8SQ7kArLfR/gCqLWj8IOtR" +
    "B3ZnAam/6WsJesCUMknWDFAKfs7gxq+2Ytp6xAHeBc3uQH0EQJo7kAL0A3BHD5hTZpr/LhDwV0xbz/AAc6GAh0QB" +
    "pAOklJkXIgGPU9p6hAKeZAcsnqQGbBekq9Wi8VKod4Dt28X1GkGhgIwy6fIW0myBQBSbQsj2oTltPQwAig5oNF8H" +
    "ugIUobiPfPo/4gHZ/EHcZ9awSDsAbMR96Ka/gjKQ0yZ9EbfVYDOnLocekOeFqM0e+C7rApBuRG23YWgAUwey72I2" +
    "PN0us24A6aOlidhy9sLQgBwUDCEXkYBNf5uUpRYmQCloedulhjZZ0R2ACCYQtLnx9YLt/DMDivRug2CDjcZNQnYk" +
    "PD8z1s8MKPLs5QVvN39zBqHLx02esdYBlszJ8783reS5yNmr4AAsl6QNOXeyrOCpAfwheRTg7IA/JY8CKMDgAXeS" +
    "RwEUYPCAB8mjAAoweMCj5FEABRg84FnyKIAC8AL+lTzgP8mjAAoweMCL5FEABVAABVAArvwAppSjd8CyDeIAAAAA" +
    "SUVORK5CYII=",
  "/icon-512.png":
    "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAAAwFBMVEUjzWEixV4XZjgSMyQSMiMRMiMRMSMRMCMR" +
    "MCIRMCEQMCIRLyIRLiERLSERLCEQLCAQKyAQKiAPKh8QKR8QKB8QJx8PJh4PJR4OJR4PJR0PJB0PIx0PIhwPIRwO" +
    "IBwNIRYOHxsOHhsNHhsNHhgOHRoOHBoNGxkOGRkNGhkNGRkNGBgLGBINFxgNFhgMFhcMFRcLFRAMFBcLFBANExcM" +
    "ExcMExYMEhYLEg8MERULERULEBULEQ8MDxQLDxQKDw4LDhSdg1KLAAAPIElEQVR42u3da3ubRhqA4QHW3m5sAhQk" +
    "RSDFUoOsE6plp42zcVb+//9qB8lJ7NSJR4qAYeZ59kuvbK/I5b01jA5g4ZHVCQ4BAAgABAACAAGAAEAAIAAQAAgA" +
    "BAACAAGAAEAAIAAQAAgAZAyAf5HVAQAABAACAAGAAEAAIAAQAAgABAACAAGATAZwSlYHAAAQAAgABAACAAGAAEAA" +
    "IAAQAAgAZDiAf5PVid/I6gAAAAIAAYAAQAAgABAACAAEAAIAAYAMB3BGVgcAABAACAAEAAIAAYAAQAAgABAACABk" +
    "OIBzsjoAAIAAQAAgABAACAAEAAIAAYAAQAAgwwH4ZHUAAAABgABAACAAEAAIAAQAAgABgABAACCTAbwmqwMAAAgA" +
    "BAACAAGAAEAAIIsABGR1AAAAAYDsBRDaVRCW/9X+mbwqLn5UUP5B+f/If8GubAPgn/txEmf5aDw6+ZYXl3+QxEko" +
    "GQDA2OGfhXGaD0883y1zHlf+gbeFkMTlWgAA05b+czn8SXT2MHghezx/8eUPJIPTYYnAB4BR00/ycvjbUTs/acug" +
    "RDDKIjsMWADAD5I88V4e/iMFJQJ/mEV+AIDWP/n9QaecvuLwvyLYGUiMXwaE4eOPx+n+0/9mwBtngQ+A9o5/JJ/8" +
    "B03/iwHXzTLfB4CV43/YD7ipyQSMBfAwfueXM5yAoQD88Ejj/0Igy84CALRm9feH4dHG/4XAJPIB0JKnf9I/6vgf" +
    "toNeauI7xCIyrTBMz1xx5PnvCGRJYNzhMg6AHw2P/vT/QsA9T88BoPn8B72Kxr9bBKZhCACNl/9g5FY3/62AsBcA" +
    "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",
  "/apple-touch-icon.png":
    "iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAMAAAAKE/YAAAAAwFBMVEUjzGEixV4huFkTPigSMyQRMyMSMiMSMSMR" +
    "MSMPMR4RMCIRLyIQLx8RLiIRLiEPLh8RLSIRLSERLCEQLCAQKyAQKiAQKR8QKB8QJx8QJx4PJh4PJR4PJR0PJB0P" +
    "Ix0PIhwOIRwOIBwOHxsOHhsOHBoOGxoNGxkNGhkMGxMNGRkNGBgLGBINFxgNFhgMFhcMFRcLFREMFBcMFBQNExcM" +
    "ExcMExYMEhYLEhAMERULERULEBULEBEMDxQLDxQKDw4LDROzd1WBAAAFhklEQVR42u3cf3eqNhgH8JDo1nnPtWMI" +
    "iAjID2tBXO3pbnU7Hb7/d7WgvUdiW0pIUojL96/2mJ58DA9JNFowkDBAoRVaoRW6HfoXCaPQCn116F8lDLiRMAqt" +
    "0HXokYRRaIWuQ3+TMAqt0FeH/i5h5ESPJYxCfxlalzAKrdBXh/5Dwij0ObpeLre/64LQBvfg2d8w7bk39xyr/EXn" +
    "3gOY8I0xnnhhYA3QMYOJH/rmWOfcCV+0rruRgRCEUAM4Gv4BoVHoG3pv0bru++jk1V5T0jF8FnBlc0SPXUzWzuAK" +
    "HCLH143+ofVJiOBb8U83RIHFbbCBySe6O0XaB+RX9rdA59QZJ7QeDGAN+ciGKNL7hNbL0tA+CdBQaPQHrUe1pXFm" +
    "o9joCdrC46w1C0ARDzWwmGM0Np/Gmr1HdrQ5f+8eBMe8w0bBpA9o7435tICfFvM3c8jIMTtHGzECl7ME3nCM3SDw" +
    "9HIbcvkojJiHGthsMX30lhzGvmPhO3TqRfEAXkws+GacMHbKjI7JocRLSBJg7+lRLPcSdNliZneLNgN0cfGdcGJV" +
    "W1h4S00WEJ5BzG7R5EDjgnXegExrichGbqcjbZEVjc229U4r80KNIrahBlOWkBoAbdd6r5ltERcEwNhk6pYNPSXm" +
    "6LJY329m+3gSOQfeeN2hbeI2rBvACXlJUGwxoR2GmAlRqyi0PmzqDWH16SUmS79MaCupVAeAgVXz/JZkU4cJPWOI" +
    "E1YlaGl93NSuXhQAJ57D0C8L2pnbBDq2a9r61frQ0GLaFdofVSBwGNSOnludaFDUFXpa3f3jLYVb19iOiauS2P1A" +
    "27XoKU+02z6zqDpNw1Ewq2vtkzftlKHjr0MHCi0h2msfNybQ42Be15pEr2YMHSu0Ql8d2m8f7wIdenWtyR1h6jJ0" +
    "zIJmG+kO0N7MDcJsUEWbyyiuCfEqAD2GgTfzvhTtzcJ8ORvcECONPvnyEoH+jqwkj1uyW6HdYDMqDwyZUp6L5lGr" +
    "KgEBfdzUKk/fABv6eKI7yL0WgBZoL2twKtQQrqHM/wr0PEOAk/lY3ZknHj1PET/yUb2ZC0dHBuSKxi9yl75gtPfE" +
    "2wxgKhqdDDXewWs6pRosqOI9IMAdDTOfTkGJXiRQANqOKNEhTRbxBGr8g1YLKgYleoUEmPGsJxSd8i9phWZEg+Y7" +
    "KoAeKNERTRZZQ/TpRF9r2Bg9LqgYQtCYPNwWxe622XawF2gAh1i83WL3vIm6D2h8DFSst8esi10DdS/Q6Ke5VM+h" +
    "AHRMkzD/HA3g2VyqG/wFelpQMQSgUbGtpLjVJEDjit4S+bSqu0cDuN4R5qJz9KYf6IQmUZPXAA5RHrsm5bEPqRj8" +
    "0dUZrxzoYYO/6B4NqyO9LqAM6IvFZdhkGReKjh8bbZjOM3URNFrG91HnaPwO3esEUqBmG6YeoDHj9jjWu3XDrWkv" +
    "0NpvJ/Q91GREixnpO5rEfwlCx1SM/wE6+SEG/aLQPUWvaJI8C0InVAxB6FsJ0ac907rB68M+oeGu2O2KAgKJ0OWb" +
    "TPf3txAIGumUJnf7pu+all+t1Zq2RYeEiiEKrWnNj3UFo1cbU8CZC17G7wSi0zTjf7qlQedhRYfOqHJ3EHEkt0/p" +
    "FJTo1V7A4Sc6rISis9WLgLPxPBOM3iP+A30nGI2rmvPnPSBtcWB0TpuMa4EAuNlktIQW6PyF2+eB8LqZP1KbW6Dx" +
    "XXP4+F81UJLRgX6cW6HzfPXyXH7jlzH4g3npIW1hbofO0/zw4iHGWPvDJm3VPdi0S5Y9HRjznKctOwd/tk6WMiVr" +
    "3zMDurvIiX6QMAqt0FeHfpQwCv1l6B8SRqEVWqEVuiX6WcIotELXofcSRqEVug79t4QB/0gYhVboq0P/K2EUWqEV" +
    "WqHb5T9McefReQvLhwAAAABJRU5ErkJggg==",
};

// ------------------------------------------------------------------ the page

const PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>0xCipherLink</title>
<meta name="theme-color" content="#0b0e14">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="CipherLink">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/icon-192.png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="stylesheet" href="/style.css">
</head>
<body>
<main>
  <header id="title">
    <h1>0x<span>CipherLink</span></h1>
    <p>Send files privately. They are locked in your browser and delete themselves.</p>
  </header>

  <section id="login" class="card" hidden>
    <h2><span class="badge">0x</span> CipherLink sign in</h2>
    <p class="note">Sign in to send files.</p>
    <form id="loginForm" novalidate>
      <label>Email<input id="email" type="email" autocomplete="username" autocapitalize="none" spellcheck="false"></label>
      <label>Password<input id="pass" type="password" autocomplete="current-password"></label>
      <button id="signInButton">Sign in</button>
    </form>
    <p id="loginStatus" role="alert"></p>
    <p class="note small">Accounts are made by the person who runs this website. There is no sign-up and no password reset by e-mail: ask them.</p>
  </section>

  <section id="send" class="card" hidden>
    <p class="account">Signed in as <b id="signedIn"></b> <button id="signOut" type="button">Sign out</button></p>
    <input id="picker" type="file" multiple>
    <label id="drop" for="picker"><b>Choose files</b><small>or drop them here &middot; up to 100 MB</small></label>
    <ul id="chosen"></ul>
    <div class="row">
      <label>Delete after
        <select id="keep">
          <option value="3600">1 hour</option>
          <option value="86400" selected>1 day</option>
          <option value="604800">7 days</option>
        </select>
      </label>
      <label>Password (optional)<input id="password" type="password" autocomplete="new-password"></label>
    </div>
    <label class="check"><input id="once" type="checkbox" checked> Also delete after the first download</label>
    <button id="sendButton">Lock and send</button>
    <p class="note small" id="mine"></p>
    <details>
      <summary>Delete a link you sent earlier</summary>
      <label>Paste the link<input id="oldLink" autocomplete="off"></label>
      <button id="oldDelete" class="plain">Delete it</button>
    </details>
  </section>

  <section id="done" class="card" hidden>
    <h2>Ready to share</h2>
    <p id="advice"></p>
    <input id="link" readonly aria-label="Link to share">
    <p class="note small" id="mineDone"></p>
    <div class="row">
      <button id="copy">Copy link</button>
      <button id="remove" class="plain">Delete now</button>
      <button id="again" class="plain">Send more</button>
    </div>
  </section>

  <section id="receive" class="card" hidden>
    <h2>Files for you</h2>
    <label id="passwordBox" hidden>Password<input id="secretWord" type="password"></label>
    <button id="openButton">Show files</button>
    <p id="who" class="box" hidden></p>
    <ul id="files"></ul>
    <p id="warning" class="box warn" hidden></p>
    <label id="sureBox" class="check" hidden><input id="sure" type="checkbox"> I was expecting this and trust the sender</label>
    <p id="onceNote" class="note" hidden>This link works once. Use your normal browser (such as Chrome), and save every file before you close this page.</p>
    <button id="downloadButton" hidden>Download</button>
    <p class="note">Open files only if you know who sent them. This page does not check for viruses.</p>
  </section>

  <progress id="bar" max="1" value="0" hidden></progress>
  <p id="status" role="status"></p>
</main>
<script src="/app.js"></script>
</body>
</html>`;

const STYLE = `
:root { color-scheme: dark; --accent: #22c55e; --line: #2a3040; --muted: #98a1b3; }
* { box-sizing: border-box; }
[hidden] { display: none !important; }
body { margin: 0; min-height: 100vh; color: #eef1f7; font: 16px/1.5 system-ui, sans-serif;
  background: radial-gradient(900px 500px at 15% -10%, #123524 0, transparent 60%),
              radial-gradient(800px 500px at 100% 0, #14213f 0, transparent 55%), #0b0e14; }
main { max-width: 560px; margin: 0 auto; padding: 2.5rem 1rem; }
h1 { margin: 0; font-size: 2rem; } h1 span { color: var(--accent); }
h2 { margin: 0 0 .6rem; font-size: 1.25rem; }
header p, .note, small { color: var(--muted); }
.small { font-size: .85rem; margin: .8rem 0 0; overflow-wrap: anywhere; }
.card { --x: 50%; --y: 0px; border: 1px solid var(--line); border-radius: 16px; padding: 1.25rem;
  background: radial-gradient(260px at var(--x) var(--y), rgba(34,197,94,.10), transparent 70%), #121622;
  transition: border-color .2s, box-shadow .2s; }
.card:hover { border-color: #3a5a48; box-shadow: 0 12px 40px rgba(34,197,94,.08); }
#picker { position: absolute; opacity: 0; width: 1px; height: 1px; }
#drop { display: block; text-align: center; padding: 1.6rem 1rem; cursor: pointer;
  border: 2px dashed var(--line); border-radius: 12px; transition: transform .15s, border-color .15s; }
#drop b { display: block; font-size: 1.15rem; }
#drop:hover, #drop.over, #picker:focus-visible + #drop { border-color: var(--accent); transform: translateY(-2px); }
.row { display: flex; gap: .75rem; flex-wrap: wrap; }
.row > * { flex: 1; min-width: 130px; }
label { display: block; margin-top: .8rem; font-size: .9rem; color: var(--muted); }
label.check { display: flex; gap: .6rem; align-items: center; color: #eef1f7; cursor: pointer; }
label.check input { width: 1.1rem; height: 1.1rem; margin: 0; accent-color: var(--accent); flex: none; }
#drop { color: #eef1f7; font-size: 1rem; margin: 0; }
input, select { width: 100%; margin-top: .25rem; padding: .65rem .75rem; font: inherit; color: #eef1f7;
  background: #0b0e14; border: 1px solid var(--line); border-radius: 10px; }
input:focus, select:focus { outline: 2px solid var(--accent); outline-offset: 1px; }
button { margin-top: .9rem; width: 100%; padding: .75rem; font: 600 1rem system-ui, sans-serif;
  color: #05230f; background: var(--accent); border: 0; border-radius: 10px; cursor: pointer;
  transition: transform .12s, filter .12s; }
button:hover { filter: brightness(1.12); transform: translateY(-2px); }
button:disabled { opacity: .5; cursor: default; transform: none; }
button.plain { color: #eef1f7; background: #232a3a; }
details { margin-top: .8rem; color: var(--muted); font-size: .9rem; }
summary { cursor: pointer; }
.box { margin: .6rem 0; padding: .65rem .8rem; border-radius: 10px; background: #1a2030;
  overflow-wrap: anywhere; }
.warn { background: #3a1d1d; color: #ffd0d0; }
ul { list-style: none; margin: .6rem 0 0; padding: 0; }
li { display: flex; gap: .6rem; align-items: center; justify-content: space-between;
  padding: .55rem .75rem; margin-top: .4rem; background: #1a2030; border-radius: 10px;
  overflow-wrap: anywhere; transition: transform .12s; }
li:hover { transform: translateX(4px); }
li small { white-space: nowrap; }
li button { width: auto; margin: 0; padding: .2rem .6rem; color: #eef1f7; background: #2c3548; }
li a { color: var(--accent); font-weight: 600; }
progress { width: 100%; margin-top: 1rem; accent-color: var(--accent); }
#status { min-height: 1.5em; } #status.bad { color: #ff8b8b; }
body.locked main { min-height: 100vh; max-width: 420px; display: flex; flex-direction: column;
  justify-content: center; }
.badge { display: inline-block; margin-right: .4rem; padding: 0 .45rem; border-radius: 7px;
  font-size: .95rem; color: #05230f; background: var(--accent); }
#login .note { margin: 0; } #login .note.small { margin-top: .6rem; }
#loginStatus { margin: .6rem 0 0; color: #ff8b8b; font-size: .9rem; }
#loginStatus:empty { display: none; }
.account { margin: 0 0 .8rem; color: var(--muted); font-size: .9rem; text-align: right; }
.account button { width: auto; margin: 0 0 0 .6rem; padding: .2rem .7rem; font-size: .85rem;
  color: #eef1f7; background: #232a3a; }
@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
`;

const SCRIPT = '"use strict";\nconst CHUNK = ' + CHUNK + ", MAX_BYTES = " + MAX_BYTES
  + ", MAX_INFO = " + MAX_INFO + ";\n" + String.raw`
const MAX_FILES = 100;
const AT_ONCE = 3;   // pieces moving at the same time
const MIN_PADDED = 65536, INFO_STEP = 4096;
const RISKY = /\.(exe|msi|msp|msix|msixbundle|appx|appxbundle|appinstaller|bat|cmd|com|scr|pif|cpl|vbs|vbe|js|jse|wsf|wsh|ps1|psm1|jar|apk|app|dmg|pkg|sh|lnk|url|reg|hta|msc|chm|iso|img|vhd|vhdx|docm|xlsm|xlam|pptm|html|htm|xhtml|mht|mhtml|svg|xll|one|deb|rpm|appimage|jnlp|inf|scf|wsc|sct|command|desktop)$/i;
const PACKED = /\.(zip|rar|7z|tar|gz|bz2|xz|zst|cab)$/i;
const $ = id => document.getElementById(id);
const utf8 = text => new TextEncoder().encode(text);
const wait = ms => new Promise(done => setTimeout(done, ms));
const toText = bytes => btoa(String.fromCharCode(...bytes))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const toBytes = text => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")),
  c => c.charCodeAt(0));
const total = files => files.reduce((sum, file) => sum + file.size, 0);
const digest = async data => new Uint8Array(await crypto.subtle.digest("SHA-256", data));
const auth = code => ({"X-Upload-Code": encodeURIComponent(code)});
// removes hidden characters that can disguise a file's real ending
const clean = name => String(name)
  .replace(/[\u0000-\u001f\u007f\u061c\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, "")
  .replace(/[.\s]+$/, "") || "file";

function size(n) {
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  return (n / 1048576).toFixed(1) + " MB";
}

// The size an upload is stretched to, so the server cannot tell the real one
// (the "Padme" rule: a few percent extra, never more than about 12%).
function paddedLength(size) {
  if (size <= MIN_PADDED) return MIN_PADDED;
  const exponent = Math.floor(Math.log2(size));
  const step = 2 ** (exponent - Math.floor(Math.log2(exponent)) - 1);
  return Math.min(Math.ceil(size / step) * step, MAX_BYTES);
}

// spaces at the end hide how many files there are and how long their names are
function padText(text) {
  const bytes = utf8(text);
  const length = Math.min(Math.ceil(bytes.length / INFO_STEP) * INFO_STEP, MAX_INFO - 16);
  const wide = new Uint8Array(Math.max(bytes.length, length)).fill(32);
  wide.set(bytes);
  return wide;
}

function say(text, bad) {
  $("status").textContent = text;
  $("status").className = bad ? "bad" : "";
}

function progress(part) {
  $("bar").hidden = part === null;
  if (part !== null) $("bar").value = part;
}

// ---------------------------------------------------------------- locking

// One key locks the files; a separate token allows "delete after download".
async function derive(secret, password, id) {
  const salt = utf8("0xCipherLink:" + id);
  let material = secret;
  if (password) {
    const base = await crypto.subtle.importKey("raw", utf8(password.normalize("NFC")),
      "PBKDF2", false, ["deriveBits"]);
    const slow = await crypto.subtle.deriveBits(
      {name: "PBKDF2", hash: "SHA-256", salt, iterations: 600000}, base, 256);
    material = new Uint8Array([...secret, ...new Uint8Array(slow)]);
  }
  const root = await crypto.subtle.importKey("raw", material, "HKDF", false,
    ["deriveKey", "deriveBits"]);
  const step = label => ({name: "HKDF", hash: "SHA-256", salt, info: utf8(label)});
  const key = await crypto.subtle.deriveKey(step("web v1"), root,
    {name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  const burn = toText(new Uint8Array(await crypto.subtle.deriveBits(step("web burn"), root, 256)));
  return {key, burn};
}

// Every piece is sealed with its own number and the piece count, so pieces
// cannot be swapped, repeated or dropped without being noticed.
function seal(label, number) {
  const iv = new Uint8Array(12);
  iv[0] = label === "info" ? 1 : 0;
  new DataView(iv.buffer).setUint32(8, number);
  return {name: "AES-GCM", iv, additionalData: utf8(label + " " + number)};
}

// ---------------------------------------------------------------- who sent it
// Each browser keeps its own signing key. The private half can never be read out.

function store(mode, action) {
  return new Promise((done, failed) => {
    const opening = indexedDB.open("cipherlink", 1);
    opening.onupgradeneeded = () => opening.result.createObjectStore("keys");
    opening.onerror = () => failed(opening.error);
    opening.onsuccess = () => {
      const db = opening.result;
      const work = db.transaction("keys", mode);
      const request = action(work.objectStore("keys"));
      work.oncomplete = () => { db.close(); done(request.result); };
      work.onabort = () => { db.close(); failed(work.error); };
    };
  });
}

let keys = null;
function senderKeys() {
  const make = () => crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"},
    false, ["sign", "verify"]);
  keys = keys || (async () => {
    let pair, kept = true;
    try {
      pair = await store("readonly", s => s.get("sender"));
      if (!pair) {
        pair = await make();
        try { await store("readwrite", s => s.add(pair, "sender")); }
        catch (error) { pair = await store("readonly", s => s.get("sender")) || pair; }
      }
    } catch (error) {
      pair = pair || await make();
      kept = false;
    }
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    return {pair, raw, code: await senderCode(raw), kept};
  })();
  return keys;
}

async function senderCode(raw) {
  const bytes = (await digest(raw)).slice(0, 8);
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("")
    .toUpperCase().match(/.{4}/g).join("-");
}

const signedText = (id, info) => utf8(JSON.stringify(["0xCipherLink", id, info.pieces,
  info.files.map(f => [f.name, f.size]), info.hashes, info.once]));

function knownSenders() {
  try { return JSON.parse(localStorage.getItem("cipherlink-senders")) || []; }
  catch (error) { return []; }
}

function rememberSender(code) {
  try {
    const list = knownSenders();
    if (!list.includes(code))
      localStorage.setItem("cipherlink-senders", JSON.stringify(list.concat(code).slice(-200)));
  } catch (error) {}
}

async function call(method, path, headers, body) {
  for (let attempt = 1; ; attempt++) {
    let response = null;
    try {
      response = await fetch(path, {method, headers, body});
    } catch (error) {
      if (attempt >= 4) throw new Error("No internet connection. Please try again.");
    }
    if (response && response.ok) return response;
    if (response && (response.status < 500 || response.status === 503 ||
        response.status === 507 || attempt >= 4)) {
      let message = "The server refused the request (" + response.status + ").";
      try { message = (await response.json()).error || message; } catch (error) {}
      const refused = new Error(message);
      refused.status = response.status;
      throw refused;
    }
    await wait(attempt * 1500);
  }
}

// ---------------------------------------------------------------- moving pieces

// Runs task(0) ... task(count - 1), a few at a time. After a failure no new ones
// start, and it waits for the running ones before reporting.
async function together(count, task) {
  let next = 0, failure = null;
  const worker = async () => {
    while (!failure && next < count) {
      const i = next++;
      try { await task(i); } catch (error) { failure = failure || error; }
    }
  };
  await Promise.all(Array.from({length: Math.min(AT_ONCE, count)}, worker));
  if (failure) throw failure;
}

// Like call("PUT"), but reports how many bytes have gone out.
async function upload(path, headers, body, onSent) {
  for (let attempt = 1; ; attempt++) {
    const request = await new Promise(done => {
      const xhr = new XMLHttpRequest();
      xhr.open("PUT", path);
      for (const name in headers) xhr.setRequestHeader(name, headers[name]);
      xhr.upload.onprogress = event => onSent(event.loaded);
      xhr.onloadend = () => done(xhr);
      xhr.send(body);
    });
    const status = request.status;
    if (status >= 200 && status < 300) return onSent(body.byteLength);
    if (!status && attempt >= 4) throw new Error("No internet connection. Please try again.");
    if (status && (status < 500 || status === 503 || status === 507 || attempt >= 4)) {
      let message = "The server refused the request (" + status + ").";
      try { message = JSON.parse(request.responseText).error || message; } catch (error) {}
      const no = new Error(message);
      no.status = status;
      throw no;
    }
    onSent(0);
    await wait(attempt * 1500);
  }
}

function timeLeft(seconds) {
  if (seconds < 60) return Math.max(1, Math.round(seconds)) + " sec left";
  return Math.round(seconds / 60) + " min left";
}

// ---------------------------------------------------------------- signing in
// Kept only while this tab is open. The server checks it again on every upload.

const LOGIN = "cipherlink-login";
let credential = "";

function remember(value) {
  credential = value;
  try {
    if (value) sessionStorage.setItem(LOGIN, value); else sessionStorage.removeItem(LOGIN);
  } catch (error) {}
}

function showLogin(message) {
  remember("");
  document.body.className = "locked";
  for (const id of ["title", "send", "done"]) $(id).hidden = true;
  $("login").hidden = false;
  $("loginStatus").textContent = message || "";
  say("");
}

function showSend() {
  document.body.className = "";
  $("login").hidden = true;
  $("title").hidden = false;
  $("send").hidden = false;
  $("signedIn").textContent = credential.slice(0, credential.indexOf(":"));
}

async function signIn(event) {
  event.preventDefault();
  const email = $("email").value.trim(), pass = $("pass").value;
  if (!email || !pass) return void ($("loginStatus").textContent = "Type your email and password.");
  if (!/^[^\s:@]+@[^\s:@]+$/.test(email))
    return void ($("loginStatus").textContent = "Type your full email address.");
  $("signInButton").disabled = true;
  $("loginStatus").textContent = "";
  try {
    await call("POST", "/api/signin", auth(email + ":" + pass));
    remember(email + ":" + pass);
    $("pass").value = "";
    showSend();
  } catch (error) {
    $("loginStatus").textContent = error.status === 403 ? "Wrong email or password."
      : error.status === 429 ? "Too many wrong tries. Wait 15 minutes and try again."
      : error.message;
  } finally {
    $("signInButton").disabled = false;
  }
}

function signOut() {
  if (busy) return;
  chosen = [];
  sent = null;
  for (const id of ["link", "oldLink", "password"]) $(id).value = "";
  showChosen();
  showLogin();
}

// An account that was removed or changed goes back to the sign-in screen.
const refused = error => error.status === 403
  && (showLogin("Your sign-in no longer works. Sign in again."), true);

// ---------------------------------------------------------------- sending

let chosen = [], sent = null, busy = false;

function item(list, name, detail) {
  const row = document.createElement("li");
  const text = document.createElement("span");
  text.textContent = name;
  const small = document.createElement("small");
  small.textContent = detail;
  row.append(text, small);
  list.append(row);
  return row;
}

function showChosen() {
  $("chosen").replaceChildren();
  chosen.forEach((file, index) => {
    const row = item($("chosen"), file.name, size(file.size));
    const remove = document.createElement("button");
    remove.textContent = "×";
    remove.setAttribute("aria-label", "Remove " + file.name);
    remove.onclick = () => { if (!busy) { chosen.splice(index, 1); showChosen(); } };
    row.append(remove);
  });
  say(chosen.length ? chosen.length + " file(s), " + size(total(chosen)) : "",
    total(chosen) > MAX_BYTES);
}

function add(files) {
  if (busy) return;
  chosen = chosen.concat(Array.from(files));
  showChosen();
}

async function send() {
  const code = credential, password = $("password").value, once = $("once").checked;
  if (!chosen.length) return say("Choose a file first.", true);
  if (chosen.length > MAX_FILES) return say("Send at most " + MAX_FILES + " files at once.", true);
  if (total(chosen) > MAX_BYTES)
    return say("Too big: " + size(total(chosen)) + ". The limit is " + size(MAX_BYTES) + ".", true);
  if (!code) return showLogin();

  busy = true;
  $("sendButton").disabled = true;
  const id = toText(crypto.getRandomValues(new Uint8Array(16)));
  const real = new Blob(chosen);
  const all = new Blob([real, new Uint8Array(paddedLength(real.size) - real.size)]);
  const pieces = Math.ceil(all.size / CHUNK);
  const path = "/api/t/" + id + "/";
  let started = false;
  try {
    say("Preparing...");
    const until = (await (await call("POST", "/api/start?ttl=" + $("keep").value,
      auth(code))).json()).until;
    const secret = crypto.getRandomValues(new Uint8Array(32));
    const {key, burn} = await derive(secret, password, id);
    const me = await senderKeys();
    const hashes = new Array(pieces), gone = new Array(pieces).fill(0);
    const whole = all.size + pieces * 16, begun = Date.now();
    const show = () => {
      const part = Math.min(gone.reduce((sum, n) => sum + n, 0) / whole, 1);
      const seconds = (Date.now() - begun) / 1000;
      progress(part * 0.99);
      if (part >= 1) return say("Almost done, saving...");
      say("Sending... " + Math.floor(part * 100) + "%"
        + (seconds > 2 && part > 0.05 ? " (about " + timeLeft(seconds / part - seconds) + ")" : ""));
    };
    show();
    await together(pieces, async i => {
      const plain = await all.slice(i * CHUNK, (i + 1) * CHUNK).arrayBuffer();
      hashes[i] = toText(await digest(plain));
      const locked = await crypto.subtle.encrypt(seal("piece/" + pieces, i), key, plain);
      started = true;
      await upload(path + i + "?until=" + until, auth(code), locked,
        sent => { gone[i] = sent; show(); });
    });
    if (once) {
      started = true;
      await call("PUT", path + "rule?until=" + until, auth(code), await digest(utf8(burn)));
    }
    const info = {v: 2, pieces, padded: all.size,
      files: chosen.map(f => ({name: f.name, size: f.size})), hashes, once};
    info.sender = toText(me.raw);
    info.signature = toText(new Uint8Array(await crypto.subtle.sign(
      {name: "ECDSA", hash: "SHA-256"}, me.pair.privateKey, signedText(id, info))));
    await call("PUT", path + "info?until=" + until, auth(code),
      await crypto.subtle.encrypt(seal("info", 0), key, padText(JSON.stringify(info))));

    sent = {id, pieces, code};
    $("link").value = location.origin + "/#" + id + "." + toText(secret) + (password ? ".p" : "");
    $("advice").textContent = (once
      ? "This link works for one download. Do not open it yourself. "
      : "Anyone who has this link can open the files until it expires. ")
      + (password ? "Tell the password a different way, for example on a phone call."
        : "Send it only to the right person.");
    $("mineDone").textContent = "Your sender code: " + me.code + ". The receiver sees it too.";
    $("send").hidden = true;
    $("done").hidden = false;
    $("remove").disabled = false;
    chosen = [];
    $("password").value = "";
    showChosen();
    say("Sent.");
  } catch (error) {
    if (started) call("DELETE", "/api/t/" + id, auth(code)).catch(() => {});
    if (refused(error)) return;
    const unreadable = error.name === "NotReadableError" || error.name === "NotFoundError";
    say(unreadable ? "Could not read a file. Choose it again." : error.message, true);
  } finally {
    busy = false;
    $("sendButton").disabled = false;
    progress(null);
  }
}

async function removeSent() {
  $("remove").disabled = true;
  try {
    await call("DELETE", "/api/t/" + sent.id + "?pieces=" + sent.pieces, auth(sent.code));
    $("link").value = "";
    say("Deleted. It can take a minute to disappear everywhere.");
  } catch (error) {
    $("remove").disabled = false;
    if (!refused(error)) say(error.message, true);
  }
}

async function removeOld() {
  const found = $("oldLink").value.trim().match(/#([A-Za-z0-9_-]{22})\./);
  const code = credential;
  if (!found) return say("Paste the whole link first.", true);
  if (!code) return showLogin();
  $("oldDelete").disabled = true;
  try {
    await call("DELETE", "/api/t/" + found[1], auth(code));
    $("oldLink").value = "";
    say("Deleted. It can take a minute to disappear everywhere.");
  } catch (error) {
    if (!refused(error)) say(error.message, true);
  } finally {
    $("oldDelete").disabled = false;
  }
}

// ---------------------------------------------------------------- receiving

const link = location.hash.match(/^#([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})(\.p)?$/);
let opened = null, unsaved = 0;

const gone = error => error.status === 404
  ? "This link has expired, was already downloaded, or was deleted." : error.message;

async function checkSender(id, info) {
  if (!info.sender) return null;
  const raw = toBytes(info.sender);
  const key = await crypto.subtle.importKey("raw", raw, {name: "ECDSA", namedCurve: "P-256"},
    true, ["verify"]);
  const genuine = await crypto.subtle.verify({name: "ECDSA", hash: "SHA-256"}, key,
    toBytes(info.signature), signedText(id, info));
  if (!genuine) throw new Error("The sender's signature is wrong. Do not use these files.");
  return senderCode(raw);
}

async function openLink() {
  const id = link[1], password = link[3] ? $("secretWord").value : "";
  if (link[3] && !password) return say("Type the password.", true);
  $("openButton").disabled = true;
  say("Checking...");
  try {
    const locked = await (await call("GET", "/api/t/" + id + "/info")).arrayBuffer();
    const {key, burn} = await derive(toBytes(link[2]), password, id);
    let info;
    try {
      info = JSON.parse(new TextDecoder().decode(
        await crypto.subtle.decrypt(seal("info", 0), key, locked)));
    } catch (error) {
      throw new Error(link[3] ? "Wrong password."
        : "This link is wrong, or the data was changed.");
    }
    const sender = await checkSender(id, info);
    opened = {id, key, burn, info, sender};
    info.files.forEach(file => item($("files"), clean(file.name), size(file.size)));

    $("who").hidden = false;
    $("who").textContent = !sender
      ? "Not signed: this link cannot show who sent it."
      : "Sender code: " + sender + ". " + (knownSenders().includes(sender)
        ? "You have opened files from this sender before."
        : "New sender. Call them and check that their code is the same.");

    const names = info.files.map(file => clean(file.name));
    const risky = names.filter(name => RISKY.test(name));
    if (risky.length || names.some(name => PACKED.test(name))) {
      $("warning").hidden = false;
      $("warning").textContent = risky.length
        ? "Careful: " + risky.join(", ") + " can run programs or scripts and harm your device."
        : "Careful: a compressed file can hide harmful programs inside.";
      $("sureBox").hidden = !risky.length;
      $("downloadButton").disabled = risky.length > 0;
    }
    $("onceNote").hidden = !info.once;
    $("openButton").hidden = true;
    $("passwordBox").hidden = true;
    $("downloadButton").hidden = false;
    say(info.files.length + " file(s), " + size(total(info.files)));
  } catch (error) {
    say(gone(error), true);
  } finally {
    $("openButton").disabled = false;
  }
}

async function download() {
  const {id, key, burn, info, sender} = opened;
  const changed = "The file was changed or damaged. Ask for it again.";
  $("downloadButton").disabled = true;
  try {
    const parts = new Array(info.pieces);
    let finished = 0;
    progress(0);
    say("Downloading... 0%");
    await together(info.pieces, async i => {
      const locked = await (await call("GET", "/api/t/" + id + "/" + i)).arrayBuffer();
      let plain;
      try {
        plain = await crypto.subtle.decrypt(seal("piece/" + info.pieces, i), key, locked);
      } catch (error) {
        throw new Error(changed);
      }
      // the sender signed these fingerprints, so nobody else can swap the content
      if (info.hashes && toText(await digest(plain)) !== info.hashes[i]) throw new Error(changed);
      parts[i] = plain;
      progress(++finished / info.pieces);
      say("Downloading... " + Math.round(finished / info.pieces * 100) + "%");
    });
    const all = new Blob(parts);
    // anything after the last file is only padding; links made earlier have none
    const expected = info.padded === undefined ? total(info.files) : info.padded;
    if (all.size !== expected || expected < total(info.files))
      throw new Error("The file is incomplete. Ask for it again.");
    $("files").replaceChildren();
    let start = 0, last = null;
    for (const file of info.files) {
      // "octet-stream" makes the browser save it, never run it as a page
      const blob = all.slice(start, start + file.size, "application/octet-stream");
      start += file.size;
      const anchor = document.createElement("a");
      anchor.href = URL.createObjectURL(blob);
      anchor.download = clean(file.name);
      anchor.textContent = "Save " + clean(file.name);
      if (info.once) {
        unsaved++;
        anchor.addEventListener("click", () => { unsaved--; }, {once: true});
      }
      last = anchor;
      const row = document.createElement("li");
      row.append(anchor);
      $("files").append(row);
    }
    let after = "";
    if (info.once) {
      try {
        await call("POST", "/api/t/" + id + "/burn?pieces=" + info.pieces, {"X-Burn": burn});
        after = " Deleted from the server. Save your files before closing this page.";
      } catch (error) {
        after = " The server copy could not be deleted now; it will expire by itself.";
      }
    }
    if (info.files.length === 1) last.click();
    if (sender) rememberSender(sender);
    $("downloadButton").hidden = true;
    $("sureBox").hidden = true;
    say("Done. Checked: the files are exactly what was sent." + after);
  } catch (error) {
    say(gone(error), true);
    $("downloadButton").disabled = false;
  } finally {
    progress(null);
  }
}

// ---------------------------------------------------------------- start

$("picker").onchange = () => { add($("picker").files); $("picker").value = ""; };
$("drop").ondragover = event => { event.preventDefault(); $("drop").className = "over"; };
$("drop").ondragleave = () => { $("drop").className = ""; };
$("drop").ondrop = event => {
  event.preventDefault();
  $("drop").className = "";
  add(event.dataTransfer.files);
};
$("sendButton").onclick = send;
$("loginForm").onsubmit = signIn;
$("signOut").onclick = signOut;
$("remove").onclick = removeSent;
$("oldDelete").onclick = removeOld;
$("again").onclick = () => { $("done").hidden = true; $("send").hidden = false; say(""); };
$("copy").onclick = async () => {
  try { await navigator.clipboard.writeText($("link").value); say("Copied."); }
  catch (error) { $("link").select(); say("Press Ctrl+C to copy."); }
};
$("openButton").onclick = openLink;
$("downloadButton").onclick = download;
$("sure").onchange = () => { $("downloadButton").disabled = !$("sure").checked; };
$("secretWord").onkeydown = event => { if (event.key === "Enter") openLink(); };
window.onbeforeunload = () => (busy || unsaved > 0) ? true : undefined;
window.onhashchange = () => location.reload();

document.addEventListener("pointermove", event => {
  for (const card of document.querySelectorAll(".card")) {
    const box = card.getBoundingClientRect();
    card.style.setProperty("--x", (event.clientX - box.left) + "px");
    card.style.setProperty("--y", (event.clientY - box.top) + "px");
  }
});

if (!location.hash) {
  try { credential = sessionStorage.getItem(LOGIN) || ""; } catch (error) {}
  if (credential) showSend(); else showLogin();
  senderKeys().then(me => {
    $("mine").textContent = "Your sender code: " + me.code
      + (me.kept ? "" : " (this browser cannot keep it, so it will change)");
  }).catch(() => {});
} else if (link) {
  $("receive").hidden = false;
  $("passwordBox").hidden = !link[3];
} else {
  say("This link is incomplete. Copy the whole link again.", true);
}
`;
