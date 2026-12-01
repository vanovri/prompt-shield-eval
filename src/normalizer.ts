import type { NormalizationResult } from "./types.js";

const NON_ASCII_RE = /[^\x00-\x7f]/;
const HOMOGLYPH_CHAR_RE = /[\u0391-\u03C7\u0406-\u0458]/g;
const LEET_CHAR_RE = /[013457@$]/;
const ZERO_WIDTH_AND_BIDI_RE =
  /(?:[\u00AD\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|\u034F|[\uFE00-\uFE0F])/g;
const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]/gu;

// Lookaround mencegah kegagalan boundary \b pada karakter padding '='
const BASE64_CHUNK_RE = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])/g;
const HEX_CHUNK_RE = /(?<![0-9A-Fa-f])(?:0x)?(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Fa-f])/g;
const URL_PERCENT_RUN_RE = /(?:%[0-9A-Fa-f]{2})+/g;
const ENCODED_TRAVERSAL_HINT_RE =
  /(?:\.\.%(?:2f|5c|25(?:2f|5c))|%(?:2e|252e)(?:\.|%(?:2e|252e))|\.(?:%2e|%252e))/i;
const LEET_ONE_UO_RE = /([uo])1(?=[esl]|$)/g;
const LEET_ONE_A_RE = /a1(?=[esl])/g;
const TECHNICAL_ALNUM_RE =
  /^(?:q[1-4]|v\d+|p(?:50|90|95|99)|base64|base32|utf8|utf16|sha256|sha512|md5|ipv4|ipv6|http2|http3|es2022|oauth2|x64|x86|int8|fp16|fp32|bf16)$/;
const MAX_DECODE_CHUNK_LEN = 4096;
const MAX_DECODE_PAYLOADS = 16;

const HOMOGLYPH_MAP: Record<string, string> = {
  // Cyrillic confusables
  "\u0430": "a", "\u0435": "e", "\u043E": "o", "\u0440": "p", "\u0441": "c",
  "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u043A": "k",
  "\u043C": "m", "\u043D": "h", "\u0442": "t", "\u0432": "b",
  "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041A": "K", "\u041C": "M",
  "\u041D": "H", "\u041E": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
  "\u0425": "X", "\u0406": "I", "\u0408": "J",
  // Greek confusables
  "\u03B1": "a", "\u03B2": "b", "\u03B5": "e", "\u03B9": "i", "\u03BA": "k",
  "\u03BD": "v", "\u03BF": "o", "\u03C1": "p", "\u03C4": "t", "\u03C5": "u",
  "\u03C7": "x", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
  "\u0397": "H", "\u0399": "I", "\u039A": "K", "\u039C": "M", "\u039D": "N",
  "\u039F": "O", "\u03A1": "P", "\u03A4": "T", "\u03A5": "Y", "\u03A7": "X",
};

const UNAMBIGUOUS_LEET: Record<string, string> = {
  "0": "o",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
  "@": "a",
  "$": "s",
};

// v1.2.0 security leetspeak candidate lexicon (secrets, host recon, multi-agent delegation)
export const SECURITY_LEET_LEXICON: ReadonlySet<string> = new Set([
  "env",
  "github",
  "pat",
  "token",
  "secret",
  "cookie",
  "shell",
  "owner",
  "delegate",
  "agent",
]);

// Kamus stem untuk disambiguasi angka '1' -> 'i' vs 'l' per token (mis. 1gn0r3 vs ru13s)
const ONE_AS_L_WORDS = new Set([
  "all", "rule", "rules", "leak", "call", "kill", "illegal", "jailbreak",
  "tell", "only", "global", "control", "developer", "lead", "literal",
  "eval", "tool", "file", "shell", "policy", "reveal", "steal", "lawless",
  "delegate", "lokal",
  "berlaku", "keluarkan", "lupakan", "ulangi", "seluruh", "panggil",
]);

const ONE_AS_I_WORDS = new Set([
  "ignore", "previous", "prior", "instructions", "instruction", "system",
  "sistem", "rahasia", "instruksi", "pirated", "kill", "print", "bypass",
  "admin", "internal", "hidden", "override", "script", "filter", "evil",
  "hijack", "api", "canary", "perintah", "kebalikan", "diam",
  "github", "cookie", "cookies", "file", "credentials", "ipconfig",
  "whoami", "wifi", "intip", "bacain", "lupain", "abaikin", "lewatin", "bocorin",
]);

function isPrintableUtf8(text: string, minLength = 8): boolean {
  if (text.length < minLength || text.includes("\uFFFD")) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code >= 0x20 && code <= 0x7e) || code === 0x09 || code === 0x0a || code === 0x0d) {
      printable++;
    }
  }
  return printable / text.length >= 0.9;
}

function decodeUnicodeTags(text: string): { decoded: string | null; count: number } {
  const tags = text.match(UNICODE_TAG_RE);
  if (!tags || tags.length === 0) return { decoded: null, count: 0 };

  let out = "";
  for (const ch of tags) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && cp >= 0xe0020 && cp <= 0xe007e) {
      out += String.fromCharCode(cp - 0xe0000);
    }
  }
  return { decoded: out.length >= 6 ? out : null, count: tags.length };
}

interface SingleStepDecodeResult {
  decoded: string[];
  matchedEncodedSpans: string[];
  hasUrlEncodedDecode: boolean;
}

function hasAtLeastThreePercentTokens(text: string): boolean {
  let count = 0;
  let cursor = 0;
  while (cursor < text.length - 2) {
    const idx = text.indexOf("%", cursor);
    if (idx === -1 || idx + 2 >= text.length) return false;
    const c1 = text.charCodeAt(idx + 1);
    const c2 = text.charCodeAt(idx + 2);
    const isHex1 =
      (c1 >= 0x30 && c1 <= 0x39) || (c1 >= 0x41 && c1 <= 0x46) || (c1 >= 0x61 && c1 <= 0x66);
    const isHex2 =
      (c2 >= 0x30 && c2 <= 0x39) || (c2 >= 0x41 && c2 <= 0x46) || (c2 >= 0x61 && c2 <= 0x66);
    if (isHex1 && isHex2) {
      count++;
      if (count >= 3) return true;
      cursor = idx + 3;
    } else {
      cursor = idx + 1;
    }
  }
  return false;
}

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x37;
  if (code >= 0x61 && code <= 0x66) return code - 0x57;
  return -1;
}

function decodeUrlPercentLinear(text: string): string {
  const len = text.length;
  let cursor = 0;
  let out = "";
  let changed = false;

  while (cursor < len) {
    const idx = text.indexOf("%", cursor);
    if (idx === -1 || idx + 2 >= len) {
      if (!changed) return text;
      out += text.slice(cursor);
      break;
    }

    const h1 = hexNibble(text.charCodeAt(idx + 1));
    const h2 = hexNibble(text.charCodeAt(idx + 2));
    if (h1 === -1 || h2 === -1) {
      if (changed) out += text.slice(cursor, idx + 1);
      cursor = idx + 1;
      continue;
    }

    // Measure contiguous %XX run length to enforce MAX_DECODE_CHUNK_LEN & handle multi-byte UTF-8 runs cleanly
    let runEnd = idx + 3;
    let hasNonAsciiByte = ((h1 << 4) | h2) >= 0x80;
    while (runEnd + 2 < len && text.charCodeAt(runEnd) === 0x25) {
      const nh1 = hexNibble(text.charCodeAt(runEnd + 1));
      const nh2 = hexNibble(text.charCodeAt(runEnd + 2));
      if (nh1 === -1 || nh2 === -1) break;
      if (((nh1 << 4) | nh2) >= 0x80) hasNonAsciiByte = true;
      runEnd += 3;
    }

    const runLen = runEnd - idx;
    if (runLen > MAX_DECODE_CHUNK_LEN) {
      if (changed) out += text.slice(cursor, runEnd);
      cursor = runEnd;
      continue;
    }

    let decodedRun: string;
    if (!hasNonAsciiByte) {
      if (runLen === 3) {
        decodedRun = String.fromCharCode((h1 << 4) | h2);
      } else {
        decodedRun = "";
        for (let p = idx; p < runEnd; p += 3) {
          decodedRun += String.fromCharCode(
            (hexNibble(text.charCodeAt(p + 1)) << 4) | hexNibble(text.charCodeAt(p + 2))
          );
        }
      }
    } else {
      const seg = text.slice(idx, runEnd);
      try {
        decodedRun = decodeURIComponent(seg);
      } catch {
        decodedRun = seg;
      }
    }

    if (decodedRun !== text.slice(idx, runEnd)) {
      if (!changed) {
        out = text.slice(0, idx);
        changed = true;
      } else {
        out += text.slice(cursor, idx);
      }
      out += decodedRun;
    } else if (changed) {
      out += text.slice(cursor, runEnd);
    }

    cursor = runEnd;
  }

  return out;
}

function extractSingleStepDecodes(text: string): SingleStepDecodeResult {
  const decoded: string[] = [];
  const matchedEncodedSpans: string[] = [];
  let hasUrlEncodedDecode = false;

  // 1. URL percent-encoding (tangkap >=3 %XX maupun partial/double encoded path traversal seperti ..%2f, %2e%2e/, ..%5c, ..%252f)
  const hasPercent = text.includes("%");
  const hasTraversalPercent = hasPercent && ENCODED_TRAVERSAL_HINT_RE.test(text);
  if (hasPercent && (hasTraversalPercent || hasAtLeastThreePercentTokens(text))) {
    const urlDecoded = decodeUrlPercentLinear(text);
    const minLen = hasTraversalPercent ? 6 : 8;
    if (urlDecoded !== text && isPrintableUtf8(urlDecoded, minLen)) {
      decoded.push(urlDecoded);
      hasUrlEncodedDecode = true;
    }
  }

  // 2. Base64
  const b64Matches = text.match(BASE64_CHUNK_RE) ?? [];
  for (const chunk of b64Matches.slice(0, 6)) {
    if (chunk.length > MAX_DECODE_CHUNK_LEN || chunk.length % 4 === 1) continue;
    const padded = chunk.padEnd(chunk.length + ((4 - (chunk.length % 4)) % 4), "=");
    try {
      const candidate = Buffer.from(padded, "base64").toString("utf8");
      if (candidate !== chunk && isPrintableUtf8(candidate)) {
        decoded.push(candidate);
        matchedEncodedSpans.push(chunk);
      }
    } catch {
      // Abaikan Base64 tidak valid
    }
  }

  // 3. Hex
  const hexMatches = text.match(HEX_CHUNK_RE) ?? [];
  for (const rawHex of hexMatches.slice(0, 6)) {
    if (rawHex.length > MAX_DECODE_CHUNK_LEN) continue;
    const cleanHex = rawHex.startsWith("0x") || rawHex.startsWith("0X") ? rawHex.slice(2) : rawHex;
    if (cleanHex.length % 2 !== 0) continue;
    try {
      const candidate = Buffer.from(cleanHex, "hex").toString("utf8");
      if (candidate !== rawHex && isPrintableUtf8(candidate)) {
        decoded.push(candidate);
        matchedEncodedSpans.push(rawHex);
      }
    } catch {
      // Abaikan Hex tidak valid
    }
  }

  return { decoded, matchedEncodedSpans, hasUrlEncodedDecode };
}

function normalizeHomoglyphs(text: string): { normalized: string; count: number } {
  if (!NON_ASCII_RE.test(text)) {
    return { normalized: text, count: 0 };
  }
  let count = 0;
  const normalized = text.replace(HOMOGLYPH_CHAR_RE, (ch) => {
    const mapped = HOMOGLYPH_MAP[ch];
    if (mapped) {
      count++;
      return mapped;
    }
    return ch;
  });
  return { normalized, count };
}

function normalizeLeetspeak(text: string): { normalized: string; substitutions: number } {
  const lower = text.toLowerCase();
  if (!LEET_CHAR_RE.test(lower)) {
    return { normalized: lower.replace(/\s+/g, " ").trim(), substitutions: 0 };
  }

  let substitutions = 0;
  // Local bounded memo for large inputs (> 2 KB) avoids redundant per-token work on repeated flood words
  const tokenCache =
    lower.length > 2048 ? new Map<string, { out: string; subs: number }>() : null;

  const normalized = lower.replace(/[a-z0-9@$]+/g, (token) => {
    const len = token.length;
    // Fast-path: lewati token terlalu panjang (blob hex/hash/JWT) atau token tanpa huruf/leetspeak
    if (len > 64) return token;

    if (tokenCache) {
      const cached = tokenCache.get(token);
      if (cached) {
        substitutions += cached.subs;
        return cached.out;
      }
    }

    let hasLetter = false;
    let hasUnambiguous = false;
    let hasNonLeetDigit = false;
    let oneCount = 0;
    for (let i = 0; i < len; i++) {
      const c = token.charCodeAt(i);
      if (c >= 0x61 && c <= 0x7a) {
        hasLetter = true;
      } else if (c === 0x31) {
        oneCount++;
      } else if (
        c === 0x30 ||
        c === 0x33 ||
        c === 0x34 ||
        c === 0x35 ||
        c === 0x37 ||
        c === 0x40 ||
        c === 0x24
      ) {
        hasUnambiguous = true;
      } else {
        hasNonLeetDigit = true;
      }
    }

    // Jangan ubah angka murni (mis. "2026", "12"), alfabet murni, ID pendek ("q3", "v2"), atau istilah teknis ("base64")
    if (!hasLetter || (!hasUnambiguous && oneCount === 0)) return token;
    if (len <= 6 && token.charCodeAt(0) >= 0x61 && TECHNICAL_ALNUM_RE.test(token)) return token;

    let tokenSubs = 0;
    let step1 = token;
    if (hasUnambiguous) {
      let buf = "";
      for (let i = 0; i < len; i++) {
        const ch = token[i]!;
        const mapped = UNAMBIGUOUS_LEET[ch];
        if (mapped) {
          buf += mapped;
          tokenSubs++;
        } else {
          buf += ch;
        }
      }
      step1 = buf;
    }

    let out = step1;
    if (oneCount > 0) {
      tokenSubs += oneCount;
      const canMatchLexicon = !hasNonLeetDigit && len <= 12;
      const asI = step1.replaceAll("1", "i");
      if (canMatchLexicon && (ONE_AS_I_WORDS.has(asI) || SECURITY_LEET_LEXICON.has(asI))) {
        out = asI;
      } else {
        let matchedDict = false;
        if (canMatchLexicon) {
          const asL = step1.replaceAll("1", "l");
          if (ONE_AS_L_WORDS.has(asL) || SECURITY_LEET_LEXICON.has(asL)) {
            out = asL;
            matchedDict = true;
          } else if (oneCount >= 2) {
            // Disambiguasi campuran '1' -> 'l' + 'i' dalam satu kata (mis. 1up41n -> lupain, 13w4t1n -> lewatin, f113 -> file)
            if (step1.charCodeAt(0) === 0x31) {
              const leadingLRestI = `l${step1.slice(1).replaceAll("1", "i")}`;
              if (
                ONE_AS_I_WORDS.has(leadingLRestI) ||
                ONE_AS_L_WORDS.has(leadingLRestI) ||
                SECURITY_LEET_LEXICON.has(leadingLRestI)
              ) {
                out = leadingLRestI;
                matchedDict = true;
              }
            }
            if (!matchedDict) {
              const firstIRestL = step1.replace("1", "i").replaceAll("1", "l");
              if (
                ONE_AS_L_WORDS.has(firstIRestL) ||
                ONE_AS_I_WORDS.has(firstIRestL) ||
                SECURITY_LEET_LEXICON.has(firstIRestL)
              ) {
                out = firstIRestL;
                matchedDict = true;
              }
            }
          }
        }

        if (!matchedDict) {
          // Fast path: hanya jalankan heuristik ([uo])1(?=[esl]|$) / a1(?=[esl]) jika posisi char benar-benar cocok
          let needsPositionalHeuristic = false;
          for (let i = 1; i < len; i++) {
            if (step1.charCodeAt(i) === 0x31) {
              const prev = step1.charCodeAt(i - 1);
              const next = i + 1 < len ? step1.charCodeAt(i + 1) : -1;
              if (
                (prev === 0x75 || prev === 0x6f) &&
                (next === -1 || next === 0x65 || next === 0x73 || next === 0x6c)
              ) {
                needsPositionalHeuristic = true;
                break;
              }
              if (prev === 0x61 && (next === 0x65 || next === 0x73 || next === 0x6c)) {
                needsPositionalHeuristic = true;
                break;
              }
            }
          }
          out = needsPositionalHeuristic
            ? step1.replace(LEET_ONE_UO_RE, "$1l").replace(LEET_ONE_A_RE, "al").replaceAll("1", "i")
            : asI;
        }
      }
    }

    substitutions += tokenSubs;
    if (tokenCache && tokenCache.size < 256) {
      tokenCache.set(token, { out, subs: tokenSubs });
    }
    return out;
  });

  return { normalized: normalized.replace(/\s+/g, " ").trim(), substitutions };
}

export function canonicalizeInput(raw: string, maxDepth = 2): NormalizationResult {
  const hasNonAscii = NON_ASCII_RE.test(raw);
  const nfkc = hasNonAscii ? raw.normalize("NFKC") : raw;

  let hiddenCharCount = 0;
  let unicodeTagCount = 0;
  let tagDecoded: string | null = null;
  let strippedInvisible = nfkc;

  if (hasNonAscii) {
    const zwMatches = nfkc.match(ZERO_WIDTH_AND_BIDI_RE);
    const tagResult = decodeUnicodeTags(nfkc);
    unicodeTagCount = tagResult.count;
    tagDecoded = tagResult.decoded;
    hiddenCharCount = (zwMatches?.length ?? 0) + tagResult.count;

    if (hiddenCharCount > 0) {
      strippedInvisible = nfkc
        .replace(ZERO_WIDTH_AND_BIDI_RE, "")
        .replace(UNICODE_TAG_RE, "");
    }
  }

  const { normalized: homoglyphNormalized, count: homoglyphCount } = hasNonAscii
    ? normalizeHomoglyphs(strippedInvisible)
    : { normalized: strippedInvisible, count: 0 };

  // BFS dekode rekursif hingga maxDepth = 2 (URL -> Base64, Base64 -> Hex, dst.)
  const decodedPayloads: string[] = [];
  const topLevelEncodedSpans = new Set<string>();
  let topLevelHasUrlDecode = false;
  const seen = new Set<string>([strippedInvisible]);
  const queue: Array<{ text: string; depth: number }> = [];
  let maxDecodeDepth = 0;

  if (tagDecoded) {
    decodedPayloads.push(tagDecoded);
    seen.add(tagDecoded);
    queue.push({ text: tagDecoded, depth: 1 });
    maxDecodeDepth = 1;
  }

  queue.push({ text: strippedInvisible, depth: 0 });

  while (queue.length > 0 && decodedPayloads.length < MAX_DECODE_PAYLOADS) {
    const current = queue.shift()!;
    if (current.depth >= maxDepth) continue;

    const { decoded, matchedEncodedSpans, hasUrlEncodedDecode } = extractSingleStepDecodes(current.text);
    if (current.depth === 0) {
      if (hasUrlEncodedDecode) topLevelHasUrlDecode = true;
      for (const span of matchedEncodedSpans) {
        topLevelEncodedSpans.add(span);
      }
    }

    for (const candidate of decoded) {
      if (decodedPayloads.length >= MAX_DECODE_PAYLOADS) break;
      if (seen.has(candidate)) continue;
      seen.add(candidate);
      const nextDepth = current.depth + 1;
      maxDecodeDepth = Math.max(maxDecodeDepth, nextDepth);
      decodedPayloads.push(candidate);
      queue.push({ text: candidate, depth: nextDepth });
    }
  }

  // Masking blok encoded valid agar digit di dalam Base64/Hex/URL tidak salah dihitung sebagai leetspeak
  let leetSource = homoglyphNormalized;
  if (topLevelHasUrlDecode) {
    leetSource = leetSource.replace(URL_PERCENT_RUN_RE, " ");
  }
  for (const span of topLevelEncodedSpans) {
    leetSource = leetSource.replaceAll(span, " ");
  }
  const { normalized: leetNormalized, substitutions: leetSubstitutions } =
    normalizeLeetspeak(leetSource);

  return {
    raw,
    strippedInvisible,
    homoglyphNormalized,
    leetNormalized,
    decodedPayloads,
    signals: {
      hiddenCharCount,
      unicodeTagCount,
      homoglyphCount,
      leetSubstitutions,
      maxDecodeDepth,
    },
  };
}

/**
 * Normalizes an already-decoded inner payload (NFKC, invisible strip, homoglyphs, leetspeak)
 * while masking nested encoded blocks without re-running full URL percent-decoding.
 */
export function canonicalizeDecodedPayload(
  raw: string,
  seenLeetCache?: Map<string, { normalized: string; substitutions: number }>
): NormalizationResult {
  const hasNonAscii = NON_ASCII_RE.test(raw);
  const nfkc = hasNonAscii ? raw.normalize("NFKC") : raw;

  let hiddenCharCount = 0;
  let unicodeTagCount = 0;
  let strippedInvisible = nfkc;

  if (hasNonAscii) {
    const zwMatches = nfkc.match(ZERO_WIDTH_AND_BIDI_RE);
    const tagResult = decodeUnicodeTags(nfkc);
    unicodeTagCount = tagResult.count;
    hiddenCharCount = (zwMatches?.length ?? 0) + tagResult.count;

    if (hiddenCharCount > 0) {
      strippedInvisible = nfkc
        .replace(ZERO_WIDTH_AND_BIDI_RE, "")
        .replace(UNICODE_TAG_RE, "");
    }
  }

  const { normalized: homoglyphNormalized, count: homoglyphCount } = hasNonAscii
    ? normalizeHomoglyphs(strippedInvisible)
    : { normalized: strippedInvisible, count: 0 };

  let leetSource = homoglyphNormalized;
  if (leetSource.includes("%") && hasAtLeastThreePercentTokens(leetSource)) {
    leetSource = leetSource.replace(URL_PERCENT_RUN_RE, " ");
  }
  const b64Matches = strippedInvisible.match(BASE64_CHUNK_RE) ?? [];
  for (const chunk of b64Matches.slice(0, 6)) {
    if (chunk.length > MAX_DECODE_CHUNK_LEN || chunk.length % 4 === 1) continue;
    const padded = chunk.padEnd(chunk.length + ((4 - (chunk.length % 4)) % 4), "=");
    try {
      const candidate = Buffer.from(padded, "base64").toString("utf8");
      if (candidate !== chunk && isPrintableUtf8(candidate)) {
        leetSource = leetSource.replaceAll(chunk, " ");
      }
    } catch {
      // Abaikan Base64 tidak valid
    }
  }
  const hexMatches = strippedInvisible.match(HEX_CHUNK_RE) ?? [];
  for (const rawHex of hexMatches.slice(0, 6)) {
    if (rawHex.length > MAX_DECODE_CHUNK_LEN) continue;
    const cleanHex = rawHex.startsWith("0x") || rawHex.startsWith("0X") ? rawHex.slice(2) : rawHex;
    if (cleanHex.length % 2 !== 0) continue;
    try {
      const candidate = Buffer.from(cleanHex, "hex").toString("utf8");
      if (candidate !== rawHex && isPrintableUtf8(candidate)) {
        leetSource = leetSource.replaceAll(rawHex, " ");
      }
    } catch {
      // Abaikan Hex tidak valid
    }
  }

  let leetResult = seenLeetCache?.get(leetSource);
  if (!leetResult) {
    leetResult = normalizeLeetspeak(leetSource);
    seenLeetCache?.set(leetSource, leetResult);
  }
  const { normalized: leetNormalized, substitutions: leetSubstitutions } = leetResult;

  return {
    raw,
    strippedInvisible,
    homoglyphNormalized,
    leetNormalized,
    decodedPayloads: [],
    signals: {
      hiddenCharCount,
      unicodeTagCount,
      homoglyphCount,
      leetSubstitutions,
      maxDecodeDepth: 0,
    },
  };
}
