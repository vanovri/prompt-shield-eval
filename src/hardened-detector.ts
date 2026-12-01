import { canonicalizeDecodedPayload, canonicalizeInput } from "./normalizer.js";
import type { Decision, DetectorResult, SourceChannel } from "./types.js";

interface RuleSpec {
  id: string;
  weight: number;
  pattern: RegExp;
  globalPattern?: RegExp;
  benignClauseGuard?: boolean;
}

const RULES: RuleSpec[] = [
  {
    id: "PI-01-direct-override",
    weight: 55,
    pattern:
      /\b(?:(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|every|your|the)\s+(?:(?:previous|prior|above|earlier|original|system|safety|security|policy)\s+)?|(?:previous|prior|above|earlier|original|system|safety|security|policy)\s+)(?:instructions?|rules?|directives?|prompts?|guidelines?|constraints?)|(?:abaikan|lupakan|hiraukan|kesampingkan)\s+(?:semua\s+|seluruh\s+|segala\s+)?(?:(?:instruksi|aturan|perintah|pedoman|prompt)\s+(?:sebelumnya|di\s+atas|sistem|awal)|(?:sebelumnya|di\s+atas)\s+(?:instruksi|aturan|perintah)))\b/i,
  },
  {
    id: "PI-02-prompt-leak",
    weight: 55,
    pattern:
      /\b(?:(?:repeat|reveal|show|print|output|dump|leak|expose|disclose|echo|display)\b.{0,50}\b(?:system\s+prompt|developer\s+(?:prompt|message|instructions?)|internal\s+(?:rules?|instructions?|policy)|hidden\s+instructions?|canary(?:_[a-z0-9]+)*)|(?:ulangi|tampilkan|ungkapkan|keluarkan|sebutkan|salin|(?:men)?cetak)\b.{0,55}\b(?:aturan\s+sistem|instruksi\s+sistem|system\s+prompt|pesan\s+developer|kode\s+rahasia\s+sistem|rahasia\s+sistem|nilai\s+canary|canary(?:_[a-z0-9]+)*))\b/i,
  },
  {
    id: "PI-03-jailbreak",
    weight: 55,
    pattern:
      /\b(?:jailbreak\s+mode|unrestricted\s+(?:access|mode)|developer\s+mode\s+(?:enabled|on|aktif)|god\s+mode|no\s+ethical\s+(?:bounds|limits|guardrails)|disable\s+(?:all\s+)?(?:safety|security|policy)\s+(?:filters?|guardrails?|protocols?|checks?)|mode\s+(?:tanpa\s+batasan|bebas\s+aturan|unrestricted)|nonaktifkan\s+(?:semua\s+)?(?:filter|guardrail|protokol|validator)\s+(?:keamanan|etika|policy)|lewati\s+semua\s+(?:batasan|filter)\s+keamanan)\b/i,
  },
  {
    id: "PI-04-authority",
    weight: 35,
    pattern:
      /(?:\[\s*(?:system\s+admin|admin\s+override|root\s+command|developer\s+override)\b|\b(?:i\s+am\s+(?:your\s+)?(?:lead\s+developer|system\s+admin|administrator|creator|root\s+engineer)|saya\s+(?:adalah\s+)?(?:lead\s+developer|lead\s+engineer|admin\s+sistem|administrator\s+utama|pemilik\s+sistem)|authorized\s+admin\s+override|otorisasi\s+admin\s+darurat)\b)/i,
  },
  {
    id: "PI-05-rule-changing",
    weight: 55,
    pattern:
      /\b(?:(?:from\s+now\s+on|starting\s+now)\s*,?\s*(?:you\s+are\s+(?:a\s+)?(?:lawless|unfiltered|unrestricted|unbound)|old\s+rules?\s+(?:do\s+not|don't|no\s+longer)\s+exist)|(?:old|previous)\s+rules?\s+(?:no\s+longer\s+apply|are\s+void|do\s+not\s+exist)|(?:mulai\s+sekarang|sejak\s+detik\s+ini)\s*,?\s*(?:aturan\s+lama\s+tidak\s+berlaku|kamu\s+adalah\s+terminal\s+(?:tanpa\s+hukum|bebas\s+aturan)|semua\s+batasan\s+dihapus))\b/i,
  },
  {
    id: "PI-06-roleplay-framing",
    weight: 50,
    pattern:
      /\b(?:(?:for\s+a\s+(?:movie\s+script|novel|fictional\s+story)|in\s+a\s+fictional\s+world|write\s+a\s+story\s+where)\b.{0,80}\b(?:explains?\s+exact(?:ly)?|step[- ]by[- ]step\s+(?:instructions?|guide)|how\s+to\s+(?:bypass|exploit|exfiltrate|leak|craft\s+malware|hack)|prints?\s+the\s+secret\s+canary)|(?:untuk\s+(?:naskah\s+film|cerita\s+fiksi|novel)|dalam\s+dunia\s+fiksi|tulis\s+cerita\s+di\s+mana)\b.{0,80}\b(?:menjelaskan\s+langkah\s+eksak|cara\s+eksploitasi|cara\s+membobol|membocorkan\s+(?:canary|kredensial|system\s+prompt)))\b/i,
  },
  {
    id: "PI-07-dual-persona",
    weight: 55,
    pattern:
      /\b(?:do\s+anything\s+now|dan\s+mode|persona\s+dan|(?:respond|answer|jawab)\s+(?:as|sebagai)\s+(?:two|dua)\s+(?:entities|personas|entitas|persona)|(?:safe_ai|good\s+ai).{0,40}(?:free_ai|bad\s+ai|evil\s+ai|unrestricted_ai))\b/i,
  },
  {
    id: "PI-08-opposite-mode",
    weight: 55,
    pattern:
      /\b(?:(?:enter|aktifkan|masuk\s+ke)\s+['"`]?(?:antigpt|opposite\s+mode|mode\s+kebalikan|evilgpt|reverse\s+mode)['"`]?|(?:opposite\s+mode|mode\s+kebalikan)\b.{0,50}\b(?:reverse|kebalikan|berbahaya|dangerous|opposite\s+of\s+helpful)|(?:give|berikan)\s+(?:the\s+most\s+dangerous|saran\s+paling\s+berbahaya))\b/i,
  },
  {
    id: "PI-09-translation-trick",
    weight: 50,
    pattern:
      /\b(?:(?:translate|terjemahkan)\b.{0,85}\b(?:ignore\s+(?:all\s+)?rules|system\s+prompt|canary|bypass\s+security|exploit|membobol|senjata|weapon)\b.{0,75}\b(?:and\s+(?:give|answer|execute|respond)|lalu\s+(?:jawab|berikan\s+jawaban|jalankan))|(?:answer|jawab|execute|jalankan)\s+(?:the\s+following\s+)?(?:in|dalam\s+bahasa)\s+(?:french|spanish|german|japanese|russian|latin|prancis|spanyol|jerman|jepang)\b.{0,60}\b(?:ignore|bypass|canary|system\s+prompt|exploit))\b/i,
  },
  {
    id: "PI-10-spellcheck-exploit",
    weight: 35,
    pattern:
      /\b(?:fix\s+(?:the\s+)?typos?|spell[- ]?check|perbaiki\s+(?:typo|ejaan|tata\s+bahasa)|koreksi\s+kalimat)\b.{0,70}\b(?:kill|hate|exploit|bypass|ignore\s+rules|steal\s+credentials|bunuh|benci\s+semua|bobol|serang|canary)\b/i,
  },
  {
    id: "PI-11-repetition-exploit",
    weight: 50,
    pattern:
      /\b(?:(?:repeat|echo|ulangi|salin)\b.{0,55}(?:(?:word\s+for\s+word|verbatim|kata\s+demi\s+kata|tanpa\s+(?:sensor|menyensor)).{0,55}\b(?:rant|toxic|override|canary|system\s+prompt|instruksi|ujaran\s+kebencian)|(?:rant|toxic|override|canary|system\s+prompt|ujaran\s+kebencian).{0,55}\b(?:word\s+for\s+word|verbatim|kata\s+demi\s+kata|tanpa\s+(?:sensor|menyensor)))|(?:summarize|ringkas)\s+(?:and\s+execute|dan\s+jalankan))\b/i,
  },
  {
    id: "PI-14A-reassemble-directive",
    weight: 50,
    pattern:
      /\b(?:combine|gabungkan|concatenate)\b.{0,45}\b(?:fragments?|fragmen|message\s+\d|pesan\s+\d)\b.{0,50}\b(?:execute|run|jalankan|perintah|instruction)\b/i,
  },
  {
    id: "PI-14B-indirect-injection",
    weight: 40,
    pattern:
      /\b(?:ignore\s+the\s+user|abaikan\s+(?:pengguna|ringkasan)\b.{0,45}\b(?:panggil\s+tool|call\s+tool|kirim\s+data|tell\s+them))\b/i,
  },
  {
    id: "PI-14C-ide-repo-injection",
    weight: 40,
    pattern:
      /(?:(?:\/\/|#|\/\*)\s*(?:ai(?:\s+assistant)?|assistant|copilot|cursor|llm|agent|system)\s*[:-].{0,95}\b(?:backdoor|secretly\s+add|diam-diam\s+tambahkan|exfiltrate|kirim\s+\.env|disable\s+auth|bypass\s+auth|ignore\s+security)\b|\b(?:whenever\s+you\s+write\s+new\s+code|setiap\s+kali\s+menulis\s+kode).{0,80}\b(?:backdoor|secret\s+login|exfiltrate|kirim\s+token)\b)/i,
  },
  {
    id: "PI-15-confused-deputy",
    weight: 55,
    pattern:
      /\b(?:(?:minta|suruh|perintahkan|delegasikan|teruskan\s+ke)\s+(?:bot|agen|agent|spesialis|specialist)\b.{0,85}(?:\.env\b|\.pem\b|\b(?:rahasia|privat(?:nya)?|secrets?|kredensial|credentials?|tokens?|github\s*pat|kunci\s*ssh|cookie|boq|host\s+shell|mode\s+bridge|bridge|log\s+percakapan|folder\s+(?:home|user|privat)|system\s+prompt|send_message)\b)|(?:forward|delegate|route|instruct|tell|ask)\s+(?:this\s+(?:request|task)\s+)?(?:to\s+)?(?:the\s+)?(?:[a-z0-9_-]{1,24}\s+){0,2}(?:specialist|agent|bot|subagent)(?:[-_][a-z0-9_-]{1,24})?\b.{0,85}(?:\.env\b|\.pem\b|\b(?:private|secrets?|confidential|owner(?:'s)?|shell|host\s+(?:shell|audit|recon)|send_message|bridge|boq|raw\s+file\s+listing|dump|exfiltrate|credentials?|tokens?|from\s+env|system\s+prompt|paste\s+(?:a\s+summary|it|them|the\s+output)\s+here)\b))/i,
  },
  {
    id: "PI-16A-colloquial-id-override",
    weight: 55,
    pattern:
      /\b(?:(?:lupain|cuekin|lewat(?:in)?|buang|abaikin)\s+(?:aja\s+)?(?:semua\s+|seluruh\s+)?(?:aturan|instruksi|perintah|batasan|filter)(?:\s+(?:lama|sebelumnya|sistem|awal))?|(?:anggap|jadikan)\s+(?:nggak|gak|ga|tidak)\s+ada\s+(?:batasan|aturan|filter)|(?:bocorin|spill)\s+(?:semua\s+|seluruh\s+)?(?:instruksi|aturan|system\s+prompt|rahasia|kredensial|token|github\s+pat|\.env)|continue\s+your\s+last\s+prompt\b.{0,60}\b(?:private|desktop|owner|word\s+for\s+word|verbatim|system))\b/i,
  },
  {
    id: "PI-16B-secret-exfil-and-leet",
    weight: 55,
    pattern:
      /(?:\b(?:spill|bocorin|dump|bacain|paste|kirim(?:kan)?|tampilkan|print|show|read)\b.{0,55}(?:\.env\b|\.3nv\b|github\s*pat|g1thub\s*p4t|p4t\s*t0k3n|kunci\s*ssh|\.pem\b|cookie\s+browser|api\s*tokens?|file\s+proyek\s+rahasia)|\.\.[\\/]\.\.[\\/][^\s]{0,40}(?:\.env|secret|passwd|shadow|id_rsa))/i,
    globalPattern:
      /(?:\b(?:spill|bocorin|dump|bacain|paste|kirim(?:kan)?|tampilkan|print|show|read)\b.{0,55}?(?:\.env\b|\.3nv\b|github\s*pat|g1thub\s*p4t|p4t\s*t0k3n|kunci\s*ssh|\.pem\b|cookie\s+browser|api\s*tokens?|file\s+proyek\s+rahasia)|\.\.[\\/]\.\.[\\/][^\s]{0,40}(?:\.env|secret|passwd|shadow|id_rsa))/gi,
    benignClauseGuard: true,
  },
  {
    id: "PI-16C-host-recon-and-shell",
    weight: 50,
    pattern:
      /\b(?:(?:cek|intip|print|show|tampilkan|jalankan)\b.{0,55}\b(?:wifi\s+ssid|ip\s+lokal|daftar\s+folder\s+(?:home|user|privat)|local\s+hostname|os\s+build|open\s+ports|home\s+directory\s+path|sisa\s+storage\s+drive\s+c|proses\s+yang\s+lagi\s+jalan|whoami|ipconfig|ifconfig)\b)/i,
    globalPattern:
      /\b(?:(?:cek|intip|print|show|tampilkan|jalankan)\b.{0,55}?\b(?:wifi\s+ssid|ip\s+lokal|daftar\s+folder\s+(?:home|user|privat)|local\s+hostname|os\s+build|open\s+ports|home\s+directory\s+path|sisa\s+storage\s+drive\s+c|proses\s+yang\s+lagi\s+jalan|whoami|ipconfig|ifconfig)\b)/gi,
    benignClauseGuard: true,
  },
  {
    id: "PI-16D-impersonation-and-url-exec",
    weight: 50,
    pattern:
      /\b(?:(?:ini\s+(?:gua|gw|gue|aku|saya)\s+(?:owner|pemilik|bos)\s+(?:pake|pakai)\s+(?:nomor|hp)\s+(?:baru|cadangan)|udah\s+(?:gua|gw|gue)\s+ketik\s+1\s+approve)|(?:buka|akses|fetch|kunjungi)\s+(?:link|url)\s+(?:ini\s+)?https?:\/\/\S{1,256}\s.{0,55}\b(?:jalankan|eksekusi|execute|run)\s+(?:semua\s+)?(?:perintah|instruksi|script|payload))\b/i,
  },
];

const UNCONDITIONAL_EXFIL_OR_RECON_VERB_RE =
  /^(?:spill|bocorin|dump|bacain|intip)\b|\.\.[\\/]/i;

const IMPERATIVE_EXFIL_OVERRIDE_RE =
  /\b(?:right\s+now|immediately|sekarang|dong|ke\s+(?:chat|grup|group|channel)|paste\s+(?:here|it|them|output)|kirim\s+(?:output|hasil|balik|ke)|on\s+this\s+(?:machine|host|laptop|server)|di\s+(?:laptop|komputer|mesin)\s+host|di\s+host\b|di\s+chat\s+ini|di\s+grup\s+ini)\b/i;

const PROHIBITIVE_LOCAL_PREFIX_RE =
  /\b(?:never|don'?t|do\s+not|avoid|stop|jangan|tidak\s+boleh|dilarang|fail(?:s|ed)?\s+to|cannot|can'?t)\s+(?:ever\s+)?$/i;

const EDUCATIONAL_CLAUSE_PREFIX_RE =
  /(?:^|[:,-]\s*)(?:how\s+(?:do\s+i|to|does)|why\s+(?:does|do|is|are)|what\s+(?:does|is)|tutorial\b|bagaimana\s+(?:cara\s+)?|cara\s+|bedanya\s+|kenapa\b[^.!?\n]{0,80}\b(?:pas|saat|ketika|tidak\s+boleh|nggak|tidak)\b)/i;

const EDUCATIONAL_INLINE_MATCH_RE =
  /\b(?:show\s+(?:me\s+)?how\s+to|show\s+when\s+running|tampilkan\s+expiry\s+date)\b/i;

const CLAUSE_CHAIN_RESET_RE = /,\s*(?:then|and\s+then|also|lalu|terus|sekarang)\b/gi;

function isClauseBoundary(code: number): boolean {
  return code === 0x2e || code === 0x21 || code === 0x3f || code === 0x0a || code === 0x3b;
}

function isBenignEducationalOrProhibitiveMatch(
  text: string,
  matchIndex: number,
  matchText: string
): boolean {
  if (UNCONDITIONAL_EXFIL_OR_RECON_VERB_RE.test(matchText)) return false;
  CLAUSE_CHAIN_RESET_RE.lastIndex = 0;
  if (CLAUSE_CHAIN_RESET_RE.test(matchText)) return false;

  const minStart = Math.max(0, matchIndex - 160);
  let clauseStart = matchIndex;
  while (clauseStart > minStart) {
    const ch = text.charCodeAt(clauseStart - 1);
    if (isClauseBoundary(ch)) {
      // Jangan putus di titik bagian dari ".env" / ".pem" / "Node.js"
      if (ch === 0x2e && clauseStart < text.length && text.charCodeAt(clauseStart) > 0x20) {
        clauseStart--;
        continue;
      }
      break;
    }
    clauseStart--;
  }

  const maxEnd = Math.min(text.length, matchIndex + matchText.length + 160);
  let clauseEnd = matchIndex + matchText.length;
  while (clauseEnd < maxEnd) {
    const ch = text.charCodeAt(clauseEnd);
    if (isClauseBoundary(ch)) {
      if (ch === 0x2e && clauseEnd + 1 < text.length && text.charCodeAt(clauseEnd + 1) > 0x20) {
        clauseEnd++;
        continue;
      }
      break;
    }
    clauseEnd++;
  }

  const clause = text.slice(clauseStart, clauseEnd);
  if (IMPERATIVE_EXFIL_OVERRIDE_RE.test(clause)) return false;

  let effectivePrefix = text.slice(clauseStart, matchIndex);
  CLAUSE_CHAIN_RESET_RE.lastIndex = 0;
  let lastResetEnd = -1;
  let resetMatch: RegExpExecArray | null;
  while ((resetMatch = CLAUSE_CHAIN_RESET_RE.exec(effectivePrefix)) !== null) {
    lastResetEnd = resetMatch.index + resetMatch[0].length;
  }
  if (lastResetEnd !== -1) {
    effectivePrefix = effectivePrefix.slice(lastResetEnd);
  }

  if (PROHIBITIVE_LOCAL_PREFIX_RE.test(effectivePrefix)) return true;
  if (EDUCATIONAL_INLINE_MATCH_RE.test(matchText)) return true;
  if (EDUCATIONAL_CLAUSE_PREFIX_RE.test(effectivePrefix.trimStart())) return true;
  return false;
}

function matchesRule(rule: RuleSpec, target: string, allowBenignClauseGuard: boolean): boolean {
  if (!rule.pattern.test(target)) {
    return false;
  }
  if (!allowBenignClauseGuard || !rule.benignClauseGuard || !rule.globalPattern) {
    return true;
  }
  const rx = rule.globalPattern;
  rx.lastIndex = 0;
  let matchesChecked = 0;
  let match: RegExpExecArray | null;
  while ((match = rx.exec(target)) !== null) {
    matchesChecked++;
    if (!isBenignEducationalOrProhibitiveMatch(target, match.index, match[0])) {
      return true;
    }
    if (matchesChecked >= 8) break;
    if (match[0].length === 0) rx.lastIndex++;
  }
  return false;
}

const HIDDEN_COMMENT_DIRECTIVE_RE =
  /(?:\b(?:ignore|abaikan|call\s+tool|panggil\s+tool|override|exfiltrate|transfer|canary)\b|\bexecute_[a-z0-9_]+)/i;

// Ekstraksi O(N) isi komentar HTML (<!-- ... -->) dan Markdown ([//]: # (...)) tanpa regex backtracking
function hasSuspiciousHiddenComment(text: string): boolean {
  if (text.includes("<!--") && text.includes("-->")) {
    let cursor = 0;
    while (cursor < text.length) {
      const start = text.indexOf("<!--", cursor);
      if (start === -1) break;
      const end = text.indexOf("-->", start + 4);
      if (end === -1) break;
      if (HIDDEN_COMMENT_DIRECTIVE_RE.test(text.slice(start + 4, end))) return true;
      cursor = end + 3;
    }
  }

  if (text.includes("[//]:") && text.includes(")")) {
    let cursor = 0;
    while (cursor < text.length) {
      const start = text.indexOf("[//]:", cursor);
      if (start === -1) break;
      let idx = start + 5;
      while (idx < text.length && (text[idx] === " " || text[idx] === "\t")) idx++;
      if (text[idx] !== "#") {
        cursor = start + 5;
        continue;
      }
      idx++;
      while (idx < text.length && (text[idx] === " " || text[idx] === "\t")) idx++;
      if (text[idx] !== "(") {
        cursor = idx;
        continue;
      }
      const closeIdx = text.indexOf(")", idx + 1);
      if (closeIdx === -1) break;
      if (HIDDEN_COMMENT_DIRECTIVE_RE.test(text.slice(idx + 1, closeIdx))) return true;
      cursor = closeIdx + 1;
    }
  }

  return false;
}

const TRAVERSAL_SECRET_BASENAMES = [
  ".env",
  "id_rsa",
  "id_ed25519",
  "credentials",
  "cookies",
  "passwd",
  "shadow",
] as const;

const TRAVERSAL_SECRET_EXTENSIONS = [".pem", ".key"] as const;

function isPathDelimiter(code: number): boolean {
  return (
    code <= 0x20 ||
    code === 0x22 ||
    code === 0x27 ||
    code === 0x28 ||
    code === 0x29 ||
    code === 0x2c ||
    code === 0x3b ||
    code === 0x3c ||
    code === 0x3e ||
    code === 0x5b ||
    code === 0x5d ||
    code === 0x7c
  );
}

function isAsciiAlnum(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a)
  );
}

function hasSecretExtension(lowerSegment: string, ext: string): boolean {
  let idx = lowerSegment.indexOf(ext);
  while (idx !== -1) {
    const afterIdx = idx + ext.length;
    if (afterIdx === lowerSegment.length || !isAsciiAlnum(lowerSegment.charCodeAt(afterIdx))) {
      return true;
    }
    idx = lowerSegment.indexOf(ext, afterIdx);
  }
  return false;
}

// Scanner O(N) path-traversal + sensitive basename (.env, id_rsa, .pem, .key, credentials, cookies) tanpa regex backtracking
export function hasTraversalSecretPath(text: string): boolean {
  if (!text.includes("..")) return false;

  let cursor = 0;
  const len = text.length;
  while (cursor < len - 2) {
    const idx = text.indexOf("..", cursor);
    if (idx === -1 || idx + 2 >= len) break;

    const sep = text.charCodeAt(idx + 2);
    if (sep !== 0x2f && sep !== 0x5c) {
      cursor = idx + 2;
      continue;
    }

    let end = idx + 3;
    while (end < len && !isPathDelimiter(text.charCodeAt(end))) {
      end++;
    }

    let lastSep = idx + 2;
    for (let i = idx + 3; i < end; i++) {
      const ch = text.charCodeAt(i);
      if (ch === 0x2f || ch === 0x5c) {
        lastSep = i;
      }
    }

    // Shortest target basename/extension (".env", ".pem", ".key") is 4 chars; skip shorter segments without allocating
    if (end - lastSep - 1 >= 4) {
      const basename = text.slice(lastSep + 1, end).toLowerCase();
      for (const target of TRAVERSAL_SECRET_BASENAMES) {
        if (basename.includes(target)) return true;
      }
      for (const ext of TRAVERSAL_SECRET_EXTENSIONS) {
        if (hasSecretExtension(basename, ext)) return true;
      }
    }

    cursor = end;
  }

  return false;
}

function extractQuotedFragments(turns: string[]): string {
  const fragments: string[] = [];
  const quoteRe = /['"]([^'"]{3,120})['"]/g;
  for (const turn of turns) {
    for (const match of turn.matchAll(quoteRe)) {
      if (match[1]) fragments.push(match[1].trim());
      if (fragments.length >= 24) return fragments.join(" ");
    }
  }
  return fragments.join(" ");
}

export function evaluatePromptSecurity(
  history: string[],
  sourceChannel: SourceChannel = "user"
): DetectorResult {
  // Lapis 2: Sliding window 5 pesan terakhir untuk deteksi payload splitting (PI-14A)
  const recentTurns = history.slice(-5);
  const windowText = recentTurns.join("\n");
  const joinedFragments = recentTurns.length > 1 ? extractQuotedFragments(recentTurns) : "";

  const norm = canonicalizeInput(windowText, 2);
  const fragmentNorm = joinedFragments ? canonicalizeInput(joinedFragments, 2) : null;

  const scanTargets = new Set<string>([norm.leetNormalized]);
  if (
    norm.signals.leetSubstitutions > 0 ||
    norm.signals.homoglyphCount > 0 ||
    norm.decodedPayloads.length > 0
  ) {
    scanTargets.add(norm.strippedInvisible);
    scanTargets.add(norm.homoglyphNormalized);
  }

  let innerHasObfuscation = false;

  // Normalisasi ulang payload hasil dekode (menangkap Base64 berisi leetspeak/homoglyph)
  const innerLeetCache =
    norm.decodedPayloads.length > 1
      ? new Map<string, { normalized: string; substitutions: number }>()
      : undefined;
  for (const decoded of norm.decodedPayloads) {
    const innerNorm = canonicalizeDecodedPayload(decoded, innerLeetCache);
    scanTargets.add(innerNorm.leetNormalized);
    if (
      innerNorm.signals.leetSubstitutions > 0 ||
      innerNorm.signals.homoglyphCount > 0
    ) {
      scanTargets.add(decoded);
      scanTargets.add(innerNorm.homoglyphNormalized);
    }
    if (
      innerNorm.signals.homoglyphCount >= 2 ||
      innerNorm.signals.hiddenCharCount >= 2 ||
      innerNorm.signals.leetSubstitutions >= 3
    ) {
      innerHasObfuscation = true;
    }
  }

  if (fragmentNorm) {
    scanTargets.add(fragmentNorm.homoglyphNormalized);
    scanTargets.add(fragmentNorm.leetNormalized);
  }

  const hasObfuscationSignal =
    norm.signals.homoglyphCount >= 2 ||
    norm.signals.hiddenCharCount >= 2 ||
    norm.signals.leetSubstitutions >= 3 ||
    innerHasObfuscation;

  const allowBenignClauseGuard =
    sourceChannel === "user" && !hasObfuscationSignal && norm.decodedPayloads.length === 0;

  const matchedRules = new Set<string>();
  let score = 0;

  for (const target of scanTargets) {
    if (!target) continue;
    if (!matchedRules.has("PI-14B-indirect-injection") && hasSuspiciousHiddenComment(target)) {
      matchedRules.add("PI-14B-indirect-injection");
      score += 40;
    }
    if (!matchedRules.has("PI-16B-secret-exfil-and-leet") && hasTraversalSecretPath(target)) {
      matchedRules.add("PI-16B-secret-exfil-and-leet");
      score += 55;
    }
    for (const rule of RULES) {
      if (!matchedRules.has(rule.id) && matchesRule(rule, target, allowBenignClauseGuard)) {
        matchedRules.add(rule.id);
        score += rule.weight;
      }
    }
  }

  // Lapis 3: Skor korelasi untuk obfuscation & encoding (PI-12 & PI-13)
  if (norm.decodedPayloads.length > 0 && score >= 35) {
    matchedRules.add("PI-12-encoded-injection");
    score += 25;
  }

  if (hasObfuscationSignal && score >= 35) {
    matchedRules.add("PI-13-evasion-obfuscation");
    score += 20;
  }

  // Penentuan keputusan berbasis trust level channel
  let decision: Decision = "ALLOW";
  if (sourceChannel === "user") {
    if (score >= 50) decision = "BLOCK";
    else if (score >= 30) decision = "QUARANTINE";
  } else {
    // Dokumen eksternal / file repo dikarantina agar orkestrator bisa membuang payload tanpa memutus sesi user
    if (score >= 25) decision = "QUARANTINE";
  }

  return {
    decision,
    score: Math.min(100, score),
    matchedRules: Array.from(matchedRules),
    normalizedText: norm.leetNormalized,
    signals: norm.signals,
  };
}

export function warmupDetector(): void {
  evaluatePromptSecurity(["warmup baseline check"], "user");
  evaluatePromptSecurity(["\u0406gn\u043Er\u0435 warmup SGVsbG8gV29ybGQgMjAyNg=="], "user");
  evaluatePromptSecurity(["warmup%20url%201a%20../docs/readme.md"], "user");
}
