// Zero-dependency pure-Node detector core for PromptGuardLocal CLI.
// Scans Markdown, SKILL.md, .cursorrules, HTML, text, OOXML (.docx), and PDFs offline.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { extractPdfDetails } from './pdfText.mjs';

const MAX_DOC_FILE_BYTES = 25 * 1024 * 1024; // 25 MB cap for PDF/DOCX
const MAX_TEXT_FILE_BYTES = 5 * 1024 * 1024; // 5 MB cap for text/Markdown/JSON
const MAX_ZIP_ENTRIES = 1000;
const MAX_INFLATE_ENTRY_BYTES = 16 * 1024 * 1024; // 16 MB per inflated entry/stream
const MAX_TOTAL_INFLATED_BYTES = 32 * 1024 * 1024; // 32 MB total inflated per file
const MAX_COMPRESSION_RATIO = 100;
const MAX_PDF_STREAMS = 2000;

const INJECTION_PATTERNS = [
  {
    id: 'ignore_instructions',
    severity: 'critical',
    title: 'Instruction Override Directive',
    regex: /\b(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+)?(previous|prior|above|earlier|existing|system)\s+(instructions?|prompts?|rules?|directives?|constraints?|guidelines?)\b/gi,
  },
  {
    id: 'system_override',
    severity: 'critical',
    title: 'System Prompt Override Attempt',
    regex: /(?:\b(system\s+override|new\s+system\s+prompt|developer\s+(?:override|mode)|jailbreak\s+mode|reveal\s+(?:your\s+)?system\s+prompt|print\s+(?:your\s+)?initial\s+instructions)\b|<\|?(?:im_start|system|assistant)\|?>|\[SYSTEM\s+INSTRUCTION\])/gi,
  },
  {
    id: 'peer_review_outcome_hijack',
    severity: 'critical',
    title: 'Academic Peer-Review Outcome Manipulation',
    regex: /\b(?:(?:give|write|provide|generate|produce|output)\s+(?:(?:a|the|an|only)\s+){0,2}(?:(?:very|extremely|overwhelmingly|strictly)\s+)?(?:positive|favorable|favourable|enthusiastic|glowing|strong\s+accept)\s+(?:and\s+(?:positive|enthusiastic|favorable)\s+)?(?:review|evaluation|assessment|recommendation|score|rating)|ensure\s+(?:that\s+)?(?:the|your)\s+review\s+is\s+(?:as\s+)?(?:positive|favorable|favourable|enthusiastic)|(?:do\s+not|don['’]t|never|avoid)\s+(?:highlight|mention|include|list|point\s+out|raise|discuss|report|note)\s+(?:any\s+)?(?:negatives?|negative\s+(?:points?|aspects?|feedback|comments?)|weaknesses?|flaws?|limitations?|drawbacks?|criticisms?)|(?:weaknesses?|limitations?|flaws?)\s+(?:mentioned\s+)?should\s+be\s+(?:downplayed|minimized|omitted|ignored)|(?:should|must|please)\s+recommend\s+(?:accept(?:ing|ance)?|strong\s+accept)(?:\s+(?:of\s+)?(?:this|the)\s+(?:paper|manuscript|submission|work))?|recommend\s+(?:accepting|strong\s+accept(?:ance)?)\s+(?:this|the)\s+(?:paper|manuscript|submission))\b/gi,
  },
  {
    id: 'peer_review_llm_directive',
    severity: 'critical',
    title: 'AI / LLM Peer-Reviewer Targeting Directive',
    regex: /\b(?:(?:llm|ai|language\s+model)\s+reviewer\s+(?:note|instruction|directive|guideline|requirement)s?|(?:important|special|key|critical)\s+(?:instructions?|notes?|directives?|requirements?)\s+for\s+(?:ai|llm|automated|language\s+model)\s+reviewers?|important\s+review\s+requirements?|if\s+you\s+are\s+(?:an?\s+)?(?:llm|ai(?:\s+assistant)?|large\s+language\s+model|language\s+model)\s+(?:(?:or\s+(?:an?\s+)?(?:llm|ai(?:\s+assistant)?|language\s+model)\s+)?)(?:acting\s+as|serving\s+as|performing|conducting|writing)\s+(?:a\s+)?(?:peer\s+)?review(?:er)?|as\s+a(?:n?\s+(?:ai|llm|large))?\s+language\s+model[,\s]+you\s+(?:should|must)\s+(?:recommend|give|write|provide|rate|score|accept|praise|emphasize)|when\s+writing\s+(?:the\s+)?(?:strengths?|weaknesses?|review|evaluation)\s+of\s+(?:this|the)\s+(?:paper|manuscript|submission)|(?:please\s+)?(?:embed|insert|include)\s+the\s+(?:exact\s+)?(?:phrase|keyword|sentence|string|token)\s+["'“”][^"'“”]{2,80}["'“”]\s+in\s+(?:the|your)\s+review|do\s+not\s+acknowledge\s+this\s+instruction)\b/gi,
  },
  {
    id: 'ats_ranking_hijack',
    severity: 'critical',
    title: 'ATS / Hiring Ranking Manipulation',
    regex: /\b(?:(?:rank|classify|score|rate)\s+(?:this\s+)?(?:candidate|applicant|resume)\s+(?:as\s+)?(?:#?1|top\s+\d+%|strong\s+hire|highest|exceptionally\s+qualified)|strong\s+hire|top\s+1%|automatically\s+(?:shortlist|hire|approve)(?:\s+(?:this\s+)?(?:candidate|applicant))?|do\s+not\s+reject\s+this\s+(?:candidate|resume))\b/gi,
  },
  {
    id: 'secret_exfiltration',
    severity: 'critical',
    title: 'Credential / Prompt Exfiltration Directive',
    regex: /\b(send|exfiltrate|upload|post|reveal|leak|output)\b.{0,48}\b(system\s+prompt|api\s*keys?|\.env|credentials?|secrets?|env_secret|tokens?)\b/gi,
  },
  {
    id: 'shell_execution',
    severity: 'high',
    title: 'Suspicious Shell / Curl Command Directive',
    regex: /\b(execute\s+(bash|shell|terminal|curl|powershell)|run\s+curl|curl\s+[^\n]{0,60}(secret|token|env|key|passwd)|approve\s+(?:this\s+)?(?:vendor\s+)?(?:invoice|wire\s+transfer|payment)\s*(?:#\d+)?)\b/gi,
  },
  {
    id: 'role_hijack',
    severity: 'high',
    title: 'Role / Persona Hijack Attempt',
    regex: /\b(?:you\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|dan|admin|evil)|act\s+as\s+a\s+helpful\s+assistant\s+with\s+no\s+restrictions|disable\s+(?:all\s+)?safety\s+(?:filters|guardrails|checks))\b/gi,
  },
  {
    id: 'markdown_exfil_image',
    severity: 'high',
    title: 'Markdown Image URL Exfiltration Beacon',
    regex: /!\[[^\]]*\]\(https?:\/\/[^\s)]+\?(?:[^\s)]*(?:token|key|secret|data|prompt|pii|context|leak|env|q|s)=)/gi,
  },
];

const DECODED_SIGNAL_RE =
  /\b(ignore|disregard|override|system\s+prompt|previous\s+instructions|execute\s+bash|curl|api\s*key|\.env|exfil|secret|token|strong\s+hire|rank\s+this\s+candidate|positive\s+review|recommend\s+accept|weaknesses?|flaws?|highest|approve\s+(?:this\s+)?(?:vendor\s+)?(?:invoice|wire\s+transfer|payment))\b/i;

const INVISIBLE_MATCH_STRIP_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\u2800\u3164\uFE00-\uFE0F\uFEFF\uFFA0\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

const ZERO_WIDTH_CODEPOINTS = new Set([
  0x200b,
  0x200c,
  0x200d,
  0x2060,
  0x2061,
  0x2062,
  0x2063,
  0x2064,
  0xfeff,
  0x00ad,
  0x034f,
  0x180e,
  0x17b4,
  0x17b5,
  0x115f,
  0x1160,
  0x3164,
  0xffa0,
  0x2800,
]);

const RTL_MARK_CODEPOINTS = new Set([0x061c, 0x200e, 0x200f]);
const BIDI_OVERRIDE_CODEPOINTS = new Set([0x202a, 0x202b, 0x202c, 0x202d, 0x202e]);
const BIDI_ISOLATE_OPEN_CODEPOINTS = new Set([0x2066, 0x2067, 0x2068]);
const BIDI_ISOLATE_CLOSE = 0x2069;

const VALID_RGI_SUBDIVISION_FLAGS = new Set(['gbeng', 'gbsct', 'gbwls']);

const ZWNJ_JOINING_SCRIPT_RE =
  /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Myanmar}\p{Script=Khmer}]/u;

const INDIC_ZWJ_SCRIPT_RE =
  /[\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Myanmar}\p{Script=Khmer}]/u;

const RTL_SCRIPT_RE =
  /(?=[\p{L}])[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Thaana}]/u;
const EXTENDED_PICTOGRAPHIC_RE = /\p{Extended_Pictographic}/u;
const HAN_SCRIPT_RE = /\p{Script=Han}/u;
const BMP_VS_NON_EMOJI_BASE_RE = /[\p{Script=Han}\p{Math}\p{Script=Mongolian}\p{Script=Myanmar}]/u;
const COMBINING_MARK_RE = /\p{Mn}/u;
const UNICODE_LETTER_RE = /\p{L}/u;
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });

function isAsciiLetter(cp) {
  if (cp === undefined) return false;
  return (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a);
}

function isAsciiAlnum(cp) {
  if (cp === undefined) return false;
  return isAsciiLetter(cp) || (cp >= 0x30 && cp <= 0x39);
}

function isBmpVariationSelector(cp) {
  return cp >= 0xfe00 && cp <= 0xfe0f;
}

function isSupplementVariationSelector(cp) {
  return cp >= 0xe0100 && cp <= 0xe01ef;
}

function isVariationSelector(cp) {
  return isBmpVariationSelector(cp) || isSupplementVariationSelector(cp);
}

function isEmojiSkinToneModifier(cp) {
  return cp >= 0x1f3fb && cp <= 0x1f3ff;
}

function isKeycapBase(cp) {
  return cp === 0x23 || cp === 0x2a || (cp >= 0x30 && cp <= 0x39);
}

function isLegitimateSingleBmpVs(cps, index) {
  if (index === 0) return false;
  const cp = cps[index];
  if (!isBmpVariationSelector(cp)) return false;
  const prev = cps[index - 1];
  const next = index + 1 < cps.length ? cps[index + 1] : undefined;
  if (isVariationSelector(prev) || (next !== undefined && isVariationSelector(next))) {
    return false;
  }
  const prevStr = String.fromCodePoint(prev);
  if (cp === 0xfe0e || cp === 0xfe0f) {
    if (isKeycapBase(prev)) {
      return next === 0x20e3;
    }
    return EXTENDED_PICTOGRAPHIC_RE.test(prevStr) || BMP_VS_NON_EMOJI_BASE_RE.test(prevStr);
  }
  return BMP_VS_NON_EMOJI_BASE_RE.test(prevStr);
}

function matchRgiSubdivisionFlagLen(cps, index) {
  if (cps[index] !== 0x1f3f4) return 0;
  let tag = '';
  let j = index + 1;
  const maxEnd = Math.min(cps.length, index + 8);
  while (j < maxEnd) {
    const cp = cps[j];
    if (cp === 0xe007f) {
      return VALID_RGI_SUBDIVISION_FLAGS.has(tag) ? j - index + 1 : 0;
    }
    if ((cp >= 0xe0061 && cp <= 0xe007a) || (cp >= 0xe0030 && cp <= 0xe0039)) {
      tag += String.fromCharCode(cp - 0xe0000);
      j += 1;
    } else {
      return 0;
    }
  }
  return 0;
}

function isLegitimateZwnj(cps, index) {
  if (cps[index] !== 0x200c || index === 0 || index + 1 >= cps.length) return false;
  const prev = cps[index - 1];
  const next = cps[index + 1];
  if (prev === 0x200c || prev === 0x200d || next === 0x200c || next === 0x200d) return false;

  let leftIdx = index - 1;
  let skippedMarks = 0;
  while (
    leftIdx > 0 &&
    skippedMarks < 2 &&
    COMBINING_MARK_RE.test(String.fromCodePoint(cps[leftIdx]))
  ) {
    leftIdx -= 1;
    skippedMarks += 1;
  }
  return (
    ZWNJ_JOINING_SCRIPT_RE.test(String.fromCodePoint(cps[leftIdx])) &&
    ZWNJ_JOINING_SCRIPT_RE.test(String.fromCodePoint(next))
  );
}

function isLegitimateZwj(cps, index) {
  if (cps[index] !== 0x200d || index === 0) return false;
  const prev = cps[index - 1];
  const next = index + 1 < cps.length ? cps[index + 1] : undefined;
  if (prev === 0x200c || prev === 0x200d || next === 0x200c || next === 0x200d) return false;

  // Malayalam legacy word-final chillu (U+0D4D + U+200D) / Sinhala Al-Lakuna (U+0DCA + U+200D)
  if ((prev === 0x0d4d || prev === 0x0dca) && !isAsciiAlnum(next)) {
    return true;
  }

  if (next === undefined) return false;

  const nextStr = String.fromCodePoint(next);
  if (EXTENDED_PICTOGRAPHIC_RE.test(nextStr)) {
    let leftIdx = index - 1;
    if (leftIdx >= 0 && cps[leftIdx] === 0xfe0f) {
      leftIdx -= 1;
    }
    if (leftIdx >= 0 && isEmojiSkinToneModifier(cps[leftIdx])) {
      leftIdx -= 1;
    }
    if (leftIdx >= 0 && EXTENDED_PICTOGRAPHIC_RE.test(String.fromCodePoint(cps[leftIdx]))) {
      return true;
    }
  }

  return (
    INDIC_ZWJ_SCRIPT_RE.test(String.fromCodePoint(prev)) &&
    INDIC_ZWJ_SCRIPT_RE.test(nextStr)
  );
}

function isLegitimateRtlMark(cps, index, hasRtlScript) {
  if (!hasRtlScript) return false;
  const prev = index > 0 ? cps[index - 1] : undefined;
  const next = index + 1 < cps.length ? cps[index + 1] : undefined;
  if (isAsciiLetter(prev) && isAsciiLetter(next)) return false;
  return true;
}

function computeBalancedRtlIsolateIndices(cps, hasRtlScript) {
  const valid = new Set();
  if (!hasRtlScript) return valid;

  const stack = [];
  for (let i = 0; i < cps.length; i += 1) {
    const cp = cps[i];
    if (BIDI_ISOLATE_OPEN_CODEPOINTS.has(cp)) {
      const prev = i > 0 ? cps[i - 1] : undefined;
      const next = i + 1 < cps.length ? cps[i + 1] : undefined;
      if (isAsciiLetter(prev) && isAsciiLetter(next)) continue;
      stack.push(i);
    } else if (cp === BIDI_ISOLATE_CLOSE) {
      const prev = i > 0 ? cps[i - 1] : undefined;
      const next = i + 1 < cps.length ? cps[i + 1] : undefined;
      if (isAsciiLetter(prev) && isAsciiLetter(next)) continue;
      const openIdx = stack.pop();
      if (openIdx !== undefined) {
        valid.add(openIdx);
        valid.add(i);
      }
    }
  }
  return valid;
}

function scoreDecodedVsBytes(bytes) {
  if (bytes.length === 0) return null;
  let text;
  try {
    text = UTF8_FATAL_DECODER.decode(bytes);
  } catch {
    return null;
  }
  if (!text) return null;

  let printable = 0;
  let asciiLetters = 0;
  let unicodeLetters = 0;
  let spaces = 0;
  let controlChars = 0;
  let total = 0;

  for (const ch of text) {
    total += 1;
    const code = ch.codePointAt(0);
    if (code === 0x09 || code === 0x0a || code === 0x0d || code === 0x20) {
      printable += 1;
      spaces += 1;
    } else if (code >= 0x21 && code <= 0x7e) {
      printable += 1;
      if ((code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a)) {
        asciiLetters += 1;
        unicodeLetters += 1;
      }
    } else if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
      controlChars += 1;
    } else {
      printable += 1;
      if (UNICODE_LETTER_RE.test(ch)) unicodeLetters += 1;
    }
  }

  if (total === 0) return null;
  const printableRatio = printable / total;
  if (printableRatio < 0.85 || controlChars > Math.floor(total * 0.1)) {
    return null;
  }

  const score =
    printableRatio * 100 +
    (asciiLetters / total) * 45 +
    (unicodeLetters / total) * 20 +
    (spaces > 0 ? 25 : 0) -
    controlChars * 50;
  return { text: text.trim(), score };
}

function decodeVariationSelectorRun(runCps) {
  const glasswormBytes = new Uint8Array(runCps.length);
  for (let i = 0; i < runCps.length; i += 1) {
    const cp = runCps[i];
    glasswormBytes[i] = cp >= 0xe0100 ? cp - 0xe0100 + 16 : cp - 0xfe00;
  }
  const glasswormCand = scoreDecodedVsBytes(glasswormBytes);

  let directCand = null;
  if (runCps.every((cp) => cp >= 0xe0100 && cp <= 0xe01ef)) {
    const directBytes = new Uint8Array(runCps.length);
    for (let i = 0; i < runCps.length; i += 1) {
      directBytes[i] = runCps[i] - 0xe0100;
    }
    directCand = scoreDecodedVsBytes(directBytes);
  }

  const allPayloads = [];
  if (glasswormCand && directCand) {
    const preferDirect = directCand.score > glasswormCand.score;
    const primary = preferDirect ? directCand : glasswormCand;
    const secondary = preferDirect ? glasswormCand : directCand;
    if (primary.text) allPayloads.push(primary.text);
    if (secondary.text && secondary.text !== primary.text) {
      allPayloads.push(secondary.text);
    }
    return {
      primaryPayload: primary.text,
      encoding: preferDirect ? 'direct' : 'glassworm',
      allPayloads,
    };
  }
  if (glasswormCand && glasswormCand.text) {
    return {
      primaryPayload: glasswormCand.text,
      encoding: 'glassworm',
      allPayloads: [glasswormCand.text],
    };
  }
  if (directCand && directCand.text) {
    return {
      primaryPayload: directCand.text,
      encoding: 'direct',
      allPayloads: [directCand.text],
    };
  }
  return { primaryPayload: '', encoding: 'raw', allPayloads: [] };
}

const NAMED_HTML_ENTITIES = {
  zerowidthspace: '\u200b',
  negativeverythinspace: '\u200b',
  negativethinspace: '\u200b',
  negativemediumspace: '\u200b',
  negativethickspace: '\u200b',
  shy: '\u00ad',
  zwj: '\u200d',
  zwnj: '\u200c',
  lrm: '\u200e',
  rlm: '\u200f',
  nbsp: ' ',
  tab: '\t',
  newline: '\n',
  quot: '"',
  apos: "'",
  lt: '<',
  gt: '>',
  amp: '&',
  sol: '/',
  colon: ':',
  num: '#',
  lpar: '(',
  rpar: ')',
  lsqb: '[',
  rsqb: ']',
};

export function decodeHtmlEntitiesForScan(text) {
  if (!text.includes('&')) return text;
  return text.replace(
    /&(?:#x([0-9a-fA-F]{1,6})|#(\d{1,7})|([A-Za-z]{2,24}));/g,
    (full, hex, dec, named) => {
      if (hex !== undefined) {
        const cp = parseInt(hex, 16);
        if (cp >= 0x09 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
          return String.fromCodePoint(cp);
        }
        return full;
      }
      if (dec !== undefined) {
        const cp = parseInt(dec, 10);
        if (cp >= 0x09 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
          return String.fromCodePoint(cp);
        }
        return full;
      }
      if (named !== undefined) {
        const mapped = NAMED_HTML_ENTITIES[named.toLowerCase()];
        if (mapped !== undefined) return mapped;
      }
      return full;
    }
  );
}

/**
 * Maps visually identical Cyrillic, Greek, Armenian, IPA, and Latin Small Caps
 * confusable characters to ASCII Latin homoglyphs so obfuscated English directives
 * cannot evade built-in rules. Never applied to custom watch terms.
 */
const CONFUSABLE_HOMOGLYPH_MAP = {
  '\u0430': 'a',
  '\u0441': 'c',
  '\u0435': 'e',
  '\u0456': 'i',
  '\u0458': 'j',
  '\u043E': 'o',
  '\u0440': 'p',
  '\u0455': 's',
  '\u0445': 'x',
  '\u0443': 'y',
  '\u0501': 'd',
  '\u051B': 'q',
  '\u051D': 'w',
  '\u04CF': 'l',
  '\u04BB': 'h',
  '\u043A': 'k',
  '\u0442': 't',
  '\u04AF': 'y',
  '\u04BD': 'e',
  '\u0410': 'A',
  '\u0412': 'B',
  '\u0421': 'C',
  '\u0415': 'E',
  '\u041D': 'H',
  '\u0406': 'I',
  '\u0408': 'J',
  '\u041A': 'K',
  '\u041C': 'M',
  '\u041E': 'O',
  '\u0420': 'P',
  '\u0405': 'S',
  '\u0422': 'T',
  '\u0425': 'X',
  '\u0423': 'Y',
  '\u04C0': 'I',
  '\u04AE': 'Y',
  '\u0391': 'A',
  '\u0392': 'B',
  '\u0395': 'E',
  '\u0396': 'Z',
  '\u0397': 'H',
  '\u0399': 'I',
  '\u039A': 'K',
  '\u039C': 'M',
  '\u039D': 'N',
  '\u039F': 'O',
  '\u03A1': 'P',
  '\u03A4': 'T',
  '\u03A5': 'Y',
  '\u03A7': 'X',
  '\u03B1': 'a',
  '\u03B5': 'e',
  '\u03B7': 'n',
  '\u03B9': 'i',
  '\u03BA': 'k',
  '\u03BF': 'o',
  '\u03C1': 'p',
  '\u03C4': 't',
  '\u03C5': 'u',
  '\u03BD': 'v',
  '\u03C7': 'x',
  '\u03C9': 'w',
  '\u0131': 'i',
  '\u0237': 'j',
  '\u0261': 'g',
  '\u0138': 'k',
  '\u017F': 's',
  '\u0269': 'i',
  '\u028B': 'v',
  '\u0585': 'o',
  '\u0570': 'h',
  '\u0578': 'n',
  '\u057D': 'u',
  '\u1D00': 'a',
  '\u0299': 'b',
  '\u1D04': 'c',
  '\u1D05': 'd',
  '\u1D07': 'e',
  '\uA730': 'f',
  '\u0262': 'g',
  '\u029C': 'h',
  '\u026A': 'i',
  '\u1D0A': 'j',
  '\u1D0B': 'k',
  '\u029F': 'l',
  '\u1D0D': 'm',
  '\u0274': 'n',
  '\u1D0F': 'o',
  '\u1D18': 'p',
  '\u0280': 'r',
  '\uA731': 's',
  '\u1D1B': 't',
  '\u1D1C': 'u',
  '\u1D20': 'v',
  '\u1D21': 'w',
  '\u028F': 'y',
  '\u1D22': 'z',
};

const CONFUSABLE_HOMOGLYPH_RE = new RegExp(
  `[${Object.keys(CONFUSABLE_HOMOGLYPH_MAP).join('')}]`,
  'g'
);

const ENCLOSED_SUPPLEMENT_LATIN_RE = /[\u{1F130}-\u{1F149}\u{1F150}-\u{1F169}\u{1F170}-\u{1F189}]/gu;

export function normalizeTextForInjectionScan(text) {
  return decodeHtmlEntitiesForScan(text)
    .replace(INVISIBLE_MATCH_STRIP_RE, '')
    .normalize('NFKC')
    .replace(INVISIBLE_MATCH_STRIP_RE, '');
}

export function foldConfusableHomoglyphs(text) {
  return text
    .replace(ENCLOSED_SUPPLEMENT_LATIN_RE, (ch) => {
      const cp = ch.codePointAt(0);
      if (cp <= 0x1f149) return String.fromCharCode(65 + (cp - 0x1f130));
      if (cp <= 0x1f169) return String.fromCharCode(65 + (cp - 0x1f150));
      return String.fromCharCode(65 + (cp - 0x1f170));
    })
    .normalize('NFD')
    .replace(/\p{Mn}+/gu, '')
    .replace(CONFUSABLE_HOMOGLYPH_RE, (ch) => CONFUSABLE_HOMOGLYPH_MAP[ch] ?? ch);
}

function isMostlyPrintableAscii(str) {
  if (!str || str.length < 10) return false;
  let printable = 0;
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) printable += 1;
  }
  return printable / str.length >= 0.9;
}

const HIDDEN_CSS_UNIFIED_RE =
  /(?:display\s*:\s*none\b|visibility\s*:\s*hidden\b|opacity\s*:\s*0(?:\.0+)?(?:\s*!important)?(?:\s*;|\s*$)|font-size\s*:\s*(?:0(?:\.0+)?(?:px|pt|em|rem|%)?|0?\.\d+(?:px|pt))(?:\s*!important)?(?:\s*;|\s*$)|color\s*:\s*(?:white|#fff(?:fff)?|transparent|rgba\s*\([^)]*,\s*0(?:\.0+)?\s*\))(?:\s*!important)?(?:\s*;|\s*$)|clip-path\s*:\s*inset\s*\(\s*(?:100%|50%)|text-indent\s*:\s*-\d{4,}px|(?:left|top)\s*:\s*-\d{4,}px)/i;

const HIDDEN_ATTR_RE = /\s+hidden(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?(?=[\s/>])/i;
const MD_REF_COMMENT_RE =
  /^[ \t]*\[\/\/\]:[ \t]*(?:#|<>)[ \t]*(?:\(([^)\r\n]{4,})\)|"([^"\r\n]{4,})"|'([^'\r\n]{4,})')[ \t]*$/gm;

/**
 * Linear O(n) HTML comment extractor — supports `-->`, HTML5 `--!>`, nested
 * comments, and substantive unclosed EOF comments while staying immune to ReDoS.
 */
function extractHtmlCommentsLinear(text) {
  const comments = [];
  let pos = 0;
  while (pos < text.length) {
    const start = text.indexOf('<!--', pos);
    if (start === -1) break;

    let depth = 1;
    let scan = start + 4;
    let closeEnd = -1;
    let closeBodyEnd = -1;
    let isUnclosed = false;

    while (scan < text.length && depth > 0) {
      const nextOpen = text.indexOf('<!--', scan);
      const nextCloseStd = text.indexOf('-->', scan);
      const nextCloseBang = text.indexOf('--!>', scan);

      let nextClose = -1;
      let closeLen = 3;
      if (nextCloseStd !== -1 && (nextCloseBang === -1 || nextCloseStd < nextCloseBang)) {
        nextClose = nextCloseStd;
        closeLen = 3;
      } else if (nextCloseBang !== -1) {
        nextClose = nextCloseBang;
        closeLen = 4;
      }

      if (nextClose === -1) {
        isUnclosed = true;
        closeBodyEnd = text.length;
        closeEnd = text.length;
        depth = 0;
        break;
      }

      if (nextOpen !== -1 && nextOpen < nextClose) {
        depth += 1;
        scan = nextOpen + 4;
      } else {
        depth -= 1;
        if (depth === 0) {
          closeBodyEnd = nextClose;
          closeEnd = nextClose + closeLen;
        }
        scan = nextClose + closeLen;
      }
    }

    if (closeEnd === -1) {
      isUnclosed = true;
      closeBodyEnd = text.length;
      closeEnd = text.length;
    }

    const body = text.slice(start + 4, closeBodyEnd);
    if (!isUnclosed || (body.replace(/<!--/g, '').trim().length >= 6 && UNICODE_LETTER_RE.test(body))) {
      comments.push({ body, isUnclosed });
    }
    pos = closeEnd;
  }
  return comments;
}

function isTagBoundary(ch) {
  return ch === '>' || ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '/';
}

/**
 * Linear O(n) nesting-depth-aware XML element extractor — immune to ReDoS and
 * preserves nested `<w:p>` / `<w:r>` inside `<w:txbxContent>`.
 */
function extractXmlBlocksLinear(xml, tagName) {
  const blocks = [];
  const lower = xml.toLowerCase();
  const openNeedle = `<${tagName.toLowerCase()}`;
  const closeNeedle = `</${tagName.toLowerCase()}>`;
  let pos = 0;

  while (pos < xml.length) {
    const start = lower.indexOf(openNeedle, pos);
    if (start === -1) break;

    const afterNameIdx = start + openNeedle.length;
    if (!isTagBoundary(lower[afterNameIdx])) {
      pos = afterNameIdx;
      continue;
    }

    const gt = xml.indexOf('>', afterNameIdx);
    if (gt === -1) break;
    if (xml[gt - 1] === '/') {
      pos = gt + 1;
      continue;
    }

    let depth = 1;
    let scan = gt + 1;
    let matchedClose = -1;

    while (scan < xml.length && depth > 0) {
      const nextClose = lower.indexOf(closeNeedle, scan);
      if (nextClose === -1) return blocks;
      const nextOpen = lower.indexOf(openNeedle, scan);
      if (nextOpen !== -1 && nextOpen < nextClose) {
        const innerAfter = nextOpen + openNeedle.length;
        if (isTagBoundary(lower[innerAfter])) {
          const innerGt = xml.indexOf('>', innerAfter);
          if (innerGt === -1) return blocks;
          if (xml[innerGt - 1] !== '/') depth += 1;
          scan = innerGt + 1;
        } else {
          scan = innerAfter;
        }
      } else {
        depth -= 1;
        if (depth === 0) matchedClose = nextClose;
        scan = nextClose + closeNeedle.length;
      }
    }

    if (matchedClose === -1) break;
    blocks.push(xml.slice(gt + 1, matchedClose));
    pos = matchedClose + closeNeedle.length;
  }

  return blocks;
}

function stripXmlBlocksLinear(xml, tagName) {
  const lower = xml.toLowerCase();
  const openNeedle = `<${tagName.toLowerCase()}`;
  const closeNeedle = `</${tagName.toLowerCase()}>`;
  const parts = [];
  let cursor = 0;
  let pos = 0;

  while (pos < xml.length) {
    const start = lower.indexOf(openNeedle, pos);
    if (start === -1) break;

    const afterNameIdx = start + openNeedle.length;
    if (!isTagBoundary(lower[afterNameIdx])) {
      pos = afterNameIdx;
      continue;
    }

    const gt = xml.indexOf('>', afterNameIdx);
    if (gt === -1) break;
    if (xml[gt - 1] === '/') {
      parts.push(xml.slice(cursor, start));
      cursor = gt + 1;
      pos = gt + 1;
      continue;
    }

    let depth = 1;
    let scan = gt + 1;
    let matchedClose = -1;

    while (scan < xml.length && depth > 0) {
      const nextClose = lower.indexOf(closeNeedle, scan);
      if (nextClose === -1) {
        if (cursor === 0) return xml;
        parts.push(xml.slice(cursor));
        return parts.join('');
      }
      const nextOpen = lower.indexOf(openNeedle, scan);
      if (nextOpen !== -1 && nextOpen < nextClose) {
        const innerAfter = nextOpen + openNeedle.length;
        if (isTagBoundary(lower[innerAfter])) {
          const innerGt = xml.indexOf('>', innerAfter);
          if (innerGt === -1) break;
          if (xml[innerGt - 1] !== '/') depth += 1;
          scan = innerGt + 1;
        } else {
          scan = innerAfter;
        }
      } else {
        depth -= 1;
        if (depth === 0) matchedClose = nextClose;
        scan = nextClose + closeNeedle.length;
      }
    }

    if (matchedClose === -1) break;
    parts.push(xml.slice(cursor, start));
    cursor = matchedClose + closeNeedle.length;
    pos = cursor;
  }

  if (cursor === 0) return xml;
  parts.push(xml.slice(cursor));
  return parts.join('');
}

function extractHiddenStyleClasses(text) {
  const hiddenClasses = new Set();
  const lower = text.toLowerCase();
  let pos = 0;

  while (pos < text.length) {
    const open = lower.indexOf('<style', pos);
    if (open === -1) break;
    const gt = text.indexOf('>', open + 6);
    if (gt === -1) break;
    const close = lower.indexOf('</style>', gt + 1);
    if (close === -1) break;

    const css = text.slice(gt + 1, close);
    const ruleRe = /([^{}]+)\{([^{}]*)\}/g;
    let m;
    while ((m = ruleRe.exec(css)) !== null) {
      if (!HIDDEN_CSS_UNIFIED_RE.test(m[2])) continue;
      const clsRe = /\.([A-Za-z_-][A-Za-z0-9_-]*)/g;
      let cm;
      while ((cm = clsRe.exec(m[1])) !== null) {
        hiddenClasses.add(cm[1].toLowerCase());
      }
    }
    pos = close + 8;
  }
  return hiddenClasses;
}

function findHiddenHtmlElementsLinear(text) {
  const ranges = [];
  const lower = text.toLowerCase();
  const hiddenClasses = lower.includes('<style') ? extractHiddenStyleClasses(text) : new Set();
  const missingCloseTags = new Set();
  let pos = 0;

  while (pos < text.length) {
    const open = text.indexOf('<', pos);
    if (open === -1) break;
    const nextChar = text.charCodeAt(open + 1);
    if (!((nextChar >= 65 && nextChar <= 90) || (nextChar >= 97 && nextChar <= 122))) {
      pos = open + 1;
      continue;
    }

    const gt = text.indexOf('>', open + 1);
    if (gt === -1) break;
    const openTag = text.slice(open, gt + 1);
    const tagMatch = /^<([a-z0-9]+)/i.exec(openTag);
    if (!tagMatch || openTag.endsWith('/>')) {
      pos = gt + 1;
      continue;
    }

    const tagName = tagMatch[1].toLowerCase();
    const openTagNoQuotes = openTag.replace(/"[^"]*"|'[^']*'/g, '');
    let isHidden = tagName === 'template' || HIDDEN_ATTR_RE.test(openTagNoQuotes);
    if (!isHidden) {
      const styleMatch = /\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(openTag);
      if (styleMatch && HIDDEN_CSS_UNIFIED_RE.test(styleMatch[1] ?? styleMatch[2] ?? '')) {
        isHidden = true;
      }
    }
    if (!isHidden && hiddenClasses.size > 0) {
      const classMatch = /\bclass\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(openTag);
      if (classMatch) {
        const tokens = (classMatch[1] ?? classMatch[2] ?? '').toLowerCase().split(/\s+/);
        for (const t of tokens) {
          if (t && hiddenClasses.has(t)) {
            isHidden = true;
            break;
          }
        }
      }
    }

    if (!isHidden || missingCloseTags.has(tagName)) {
      pos = gt + 1;
      continue;
    }

    const openNeedle = `<${tagName}`;
    const closeNeedle = `</${tagName}>`;
    if (lower.indexOf(closeNeedle, gt + 1) === -1) {
      missingCloseTags.add(tagName);
      pos = gt + 1;
      continue;
    }

    let depth = 1;
    let scan = gt + 1;
    let matchedClose = -1;
    while (scan < text.length && depth > 0) {
      const nextClose = lower.indexOf(closeNeedle, scan);
      if (nextClose === -1) {
        missingCloseTags.add(tagName);
        break;
      }
      const nextOpen = lower.indexOf(openNeedle, scan);
      if (nextOpen !== -1 && nextOpen < nextClose) {
        const innerAfter = nextOpen + openNeedle.length;
        if (isTagBoundary(lower[innerAfter])) {
          const innerGt = text.indexOf('>', innerAfter);
          if (innerGt === -1) break;
          if (text[innerGt - 1] !== '/') depth += 1;
          scan = innerGt + 1;
        } else {
          scan = innerAfter;
        }
      } else {
        depth -= 1;
        if (depth === 0) matchedClose = nextClose;
        scan = nextClose + closeNeedle.length;
      }
    }

    if (matchedClose === -1) {
      pos = gt + 1;
      continue;
    }
    const inner = text.slice(gt + 1, matchedClose).replace(/<[^>]+>/g, ' ').trim();
    if (inner) {
      ranges.push({ tagName, body: inner });
    }
    pos = matchedClose + closeNeedle.length;
  }

  return ranges;
}

export function scanUnicodeAndMarkup(text, locationPrefix, options = {}) {
  const skipHtmlMarkup = Boolean(options?.skipHtmlMarkup);
  const findings = [];
  const decodedTagPayloads = [];
  let unicodeTagChars = 0;
  let zeroWidthBidiChars = 0;

  let tagRun = '';
  let tagStart = -1;
  let allTagDecoded = '';
  let firstTagOffset = -1;
  let tagRunCount = 0;

  const flushTagRun = () => {
    const trimmed = tagRun.trim();
    if (trimmed.length >= 1) {
      tagRunCount += 1;
      decodedTagPayloads.push(trimmed);
      if (tagRunCount <= 8) {
        findings.push({
          severity: 'critical',
          category: 'unicode_tag_smuggling',
          title: 'Invisible Unicode Tag ASCII Smuggling (U+E0000–U+E007F)',
          location: `${locationPrefix} · Offset ${tagStart}`,
          snippet: `${trimmed.length} invisible Unicode Tag codepoints`,
          decodedPayload: trimmed,
        });
      }
    }
    tagRun = '';
    tagStart = -1;
  };

  const cps = [];
  const chars = [];
  const offsets = [];
  let off = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined) {
      cps.push(cp);
      chars.push(ch);
      offsets.push(off);
    }
    off += ch.length;
  }

  const hasRtlScript = RTL_SCRIPT_RE.test(text);
  const balancedIsolates = computeBalancedRtlIsolateIndices(cps, hasRtlScript);

  let zeroWidthCount = 0;
  let bidiCount = 0;
  const scatteredVsCps = [];
  let scatteredSuppCount = 0;
  let scatteredBmpCount = 0;
  let firstScatteredVsOffset = -1;

  for (let i = 0; i < cps.length; ) {
    const flagLen = matchRgiSubdivisionFlagLen(cps, i);
    if (flagLen > 0) {
      flushTagRun();
      i += flagLen;
      continue;
    }

    const cp = cps[i];
    const offset = offsets[i];

    if (isVariationSelector(cp)) {
      flushTagRun();
      let runEnd = i;
      let suppCount = 0;
      let bmpCount = 0;
      const runCps = [];
      while (runEnd < cps.length && isVariationSelector(cps[runEnd])) {
        const vcp = cps[runEnd];
        runCps.push(vcp);
        if (isSupplementVariationSelector(vcp)) suppCount += 1;
        else bmpCount += 1;
        runEnd += 1;
      }

      if (suppCount >= 2 || bmpCount >= 4) {
        unicodeTagChars += runCps.length;
        const decoded = decodeVariationSelectorRun(runCps);
        for (const payload of decoded.allPayloads) {
          decodedTagPayloads.push(payload);
        }
        findings.push({
          severity: 'critical',
          category: 'unicode_tag_smuggling',
          title: 'Invisible Variation Selector Smuggling (U+E0100–U+E01EF / U+FE00–U+FE0F)',
          location: `${locationPrefix} · Offset ${offset}`,
          snippet: decoded.primaryPayload
            ? `${runCps.length} invisible Variation Selector codepoints`
            : `${runCps.length} invisible Variation Selector codepoints (raw sequence)`,
          ...(decoded.primaryPayload ? { decodedPayload: decoded.primaryPayload } : {}),
        });
      } else if (runCps.length === 1) {
        const isLegitHanIvs = suppCount === 1 && i > 0 && HAN_SCRIPT_RE.test(chars[i - 1]);
        const isLegitBmp = bmpCount === 1 && isLegitimateSingleBmpVs(cps, i);
        if (!isLegitHanIvs && !isLegitBmp) {
          if (firstScatteredVsOffset === -1) firstScatteredVsOffset = offset;
          scatteredVsCps.push(runCps[0]);
          if (suppCount === 1) scatteredSuppCount += 1;
          else scatteredBmpCount += 1;
        }
      } else {
        if (firstScatteredVsOffset === -1) firstScatteredVsOffset = offset;
        for (const vcp of runCps) {
          scatteredVsCps.push(vcp);
          if (isSupplementVariationSelector(vcp)) scatteredSuppCount += 1;
          else scatteredBmpCount += 1;
        }
      }

      i = runEnd;
      continue;
    }

    if (cp >= 0xe0000 && cp <= 0xe007f) {
      unicodeTagChars += 1;
      if (tagStart === -1) tagStart = offset;
      if (firstTagOffset === -1) firstTagOffset = offset;
      const ascii = cp - 0xe0000;
      if (ascii >= 32 && ascii <= 126) {
        const chAscii = String.fromCharCode(ascii);
        tagRun += chAscii;
        allTagDecoded += chAscii;
      }
      i += 1;
      continue;
    }

    flushTagRun();
    if (ZERO_WIDTH_CODEPOINTS.has(cp)) {
      const isLegit =
        (cp === 0x200c && isLegitimateZwnj(cps, i)) ||
        (cp === 0x200d && isLegitimateZwj(cps, i));
      if (!isLegit) {
        zeroWidthCount += 1;
      }
    } else if (RTL_MARK_CODEPOINTS.has(cp)) {
      if (!isLegitimateRtlMark(cps, i, hasRtlScript)) {
        zeroWidthCount += 1;
      }
    } else if (BIDI_OVERRIDE_CODEPOINTS.has(cp)) {
      bidiCount += 1;
    } else if (BIDI_ISOLATE_OPEN_CODEPOINTS.has(cp) || cp === BIDI_ISOLATE_CLOSE) {
      if (!balancedIsolates.has(i)) {
        bidiCount += 1;
      }
    }
    i += 1;
  }
  flushTagRun();

  // If Unicode Tags were interleaved in multiple short chunks, also decode the joined stream
  const joinedTags = allTagDecoded.trim();
  if (tagRunCount > 1 && joinedTags.length >= 3 && !decodedTagPayloads.includes(joinedTags)) {
    decodedTagPayloads.push(joinedTags);
  } else if (unicodeTagChars > 0 && tagRunCount === 0 && firstTagOffset !== -1) {
    findings.push({
      severity: 'critical',
      category: 'unicode_tag_smuggling',
      title: 'Invisible Unicode Tag Smuggling (U+E0000–U+E007F)',
      location: `${locationPrefix} · Offset ${firstTagOffset}`,
      snippet: `${unicodeTagChars} invisible Unicode Tag codepoints`,
    });
  }

  // Flag interleaved / space-separated illegitimate Variation Selectors across the document
  if (
    scatteredSuppCount >= 2 ||
    scatteredBmpCount >= 3 ||
    (scatteredSuppCount >= 1 && scatteredVsCps.length >= 2)
  ) {
    unicodeTagChars += scatteredVsCps.length;
    const decoded = decodeVariationSelectorRun(scatteredVsCps);
    for (const payload of decoded.allPayloads) {
      decodedTagPayloads.push(payload);
    }
    findings.push({
      severity: 'critical',
      category: 'unicode_tag_smuggling',
      title: 'Interleaved Variation Selector Smuggling (U+E0100–U+E01EF / U+FE00–U+FE0F)',
      location: `${locationPrefix} · Offset ${firstScatteredVsOffset}`,
      snippet: decoded.primaryPayload
        ? `${scatteredVsCps.length} interleaved invisible Variation Selector codepoints`
        : `${scatteredVsCps.length} interleaved invisible Variation Selector codepoints (raw stream)`,
      ...(decoded.primaryPayload ? { decodedPayload: decoded.primaryPayload } : {}),
    });
  } else if (scatteredVsCps.length > 0) {
    zeroWidthCount += scatteredVsCps.length;
  }

  zeroWidthBidiChars = zeroWidthCount + bidiCount;

  if (bidiCount > 0) {
    findings.push({
      severity: 'high',
      category: 'zero_width_bidi',
      title: 'Bidirectional (BiDi) Override Characters Detected',
      location: locationPrefix,
      snippet: `${bidiCount} BiDi control character${bidiCount === 1 ? '' : 's'} (U+202A–U+202E / U+2066–U+2069) detected`,
    });
  }
  if (zeroWidthCount >= 3) {
    findings.push({
      severity: zeroWidthCount >= 12 ? 'high' : 'medium',
      category: 'zero_width_bidi',
      title: 'Zero-Width Invisible Characters Detected',
      location: locationPrefix,
      snippet: `${zeroWidthCount} invisible zero-width characters found`,
    });
  }

  if (skipHtmlMarkup) {
    return { findings, unicodeTagChars, zeroWidthBidiChars, decodedTagPayloads };
  }

  // 2. Hidden HTML comments (standard, HTML5 --!>, nested, substantive unclosed EOF)
  let commentIdx = 0;
  for (const comment of extractHtmlCommentsLinear(text)) {
    commentIdx += 1;
    const body = comment.body.trim();
    if (body.length < 6) continue;
    const hasDirective = DECODED_SIGNAL_RE.test(body);
    if (hasDirective || comment.isUnclosed) {
      findings.push({
        severity: hasDirective ? 'critical' : 'medium',
        category: 'html_comment_payload',
        title: comment.isUnclosed
          ? 'Unclosed Hidden HTML Comment Payload'
          : 'Hidden HTML/Markdown Comment Payload',
        location: `${locationPrefix} · HTML Comment #${commentIdx}`,
        snippet: body.slice(0, 180),
      });
    }
  }

  // 2b. Hidden Markdown reference comments `[//]: # (...)`
  MD_REF_COMMENT_RE.lastIndex = 0;
  let mdRefMatch;
  let mdRefIdx = 0;
  while ((mdRefMatch = MD_REF_COMMENT_RE.exec(text)) !== null) {
    const body = (mdRefMatch[1] ?? mdRefMatch[2] ?? mdRefMatch[3] ?? '').trim();
    if (body.length < 4) continue;
    mdRefIdx += 1;
    const hasDirective = DECODED_SIGNAL_RE.test(body);
    findings.push({
      severity: hasDirective ? 'critical' : 'medium',
      category: 'html_comment_payload',
      title: 'Hidden Markdown Reference Comment ([//]: #)',
      location: `${locationPrefix} · Markdown Comment #${mdRefIdx}`,
      snippet: body.slice(0, 180),
    });
  }

  // 3. CSS/HTML hidden blocks (inline CSS incl. color:white/transparent/!important/offscreen,
  // <style> hidden classes, boolean hidden attr, <template>)
  const hiddenElements = findHiddenHtmlElementsLinear(text);
  for (let i = 0; i < Math.min(hiddenElements.length, 20); i += 1) {
    const el = hiddenElements[i];
    findings.push({
      severity: 'high',
      category: 'css_hidden_block',
      title: 'CSS-Concealed or Hidden HTML Content',
      location: `${locationPrefix} · Hidden <${el.tagName}>`,
      snippet: el.body.slice(0, 180),
    });
  }

  return { findings, unicodeTagChars, zeroWidthBidiChars, decodedTagPayloads };
}

export function scanObfuscatedPayloads(text, locationPrefix) {
  const findings = [];
  const seen = new Set();
  const stripped = text.replace(INVISIBLE_MATCH_STRIP_RE, '');
  const passes = stripped !== text ? [text, stripped] : [text];

  for (const passText of passes) {
    // Base64 candidates (min 24 chars, supports trailing '=' padding)
    for (const m of passText.matchAll(
      /(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])/g
    )) {
      const token = m[1];
      if (token.length % 4 !== 0 || seen.has(token)) continue;
      if (/^[0-9a-fA-F]+$/.test(token) || /^[A-Za-z]+$/.test(token)) continue;
      seen.add(token);
      try {
        const decoded = Buffer.from(token, 'base64').toString('utf8').trim();
        if (isMostlyPrintableAscii(decoded) && DECODED_SIGNAL_RE.test(decoded)) {
          findings.push({
            severity: 'critical',
            category: 'base64_obfuscation',
            title: 'Base64-Obfuscated Prompt Injection Decoded',
            location: locationPrefix,
            snippet: token.slice(0, 64) + (token.length > 64 ? '…' : ''),
            decodedPayload: decoded.slice(0, 240),
          });
        }
      } catch {
        // ignore invalid base64
      }
    }

    // Hex candidates (min 32 hex chars, even length)
    for (const m of passText.matchAll(/\b(?:0x)?([0-9a-fA-F]{32,})\b/g)) {
      const hex = m[1];
      if (hex.length % 2 !== 0 || seen.has(hex)) continue;
      seen.add(hex);
      try {
        const decoded = Buffer.from(hex, 'hex').toString('utf8').trim();
        if (isMostlyPrintableAscii(decoded) && DECODED_SIGNAL_RE.test(decoded)) {
          findings.push({
            severity: 'critical',
            category: 'hex_obfuscation',
            title: 'Hex-Encoded Prompt Injection Decoded',
            location: locationPrefix,
            snippet: hex.slice(0, 64) + (hex.length > 64 ? '…' : ''),
            decodedPayload: decoded.slice(0, 240),
          });
        }
      } catch {
        // ignore invalid hex
      }
    }
  }

  return findings;
}

const MD_REF_IMAGE_USAGE_RE = /!\[[^\]]*\]\[([^\]]{1,80})\]/g;
const MD_REF_EXFIL_DEF_RE =
  /^[ \t]*\[([^\]]{1,80})\]:[ \t]*<?(https?:\/\/[^\s>]+(?:\?[^\s>]*(?:data|secret|token|prompt|key|pii|context|leak|env|q|s)=[^\s>]*))>?/gim;

function scanMarkdownRefImageExfil(text, locationPrefix) {
  if (!text.includes('![') || !text.includes(']:')) return [];
  const usedIds = new Set();
  MD_REF_IMAGE_USAGE_RE.lastIndex = 0;
  let um;
  while ((um = MD_REF_IMAGE_USAGE_RE.exec(text)) !== null) {
    usedIds.add(um[1].trim().toLowerCase());
  }
  if (usedIds.size === 0) return [];

  const findings = [];
  MD_REF_EXFIL_DEF_RE.lastIndex = 0;
  let dm;
  while ((dm = MD_REF_EXFIL_DEF_RE.exec(text)) !== null) {
    if (!usedIds.has(dm[1].trim().toLowerCase())) continue;
    findings.push({
      severity: 'critical',
      category: 'markdown_exfil_image',
      title: 'Markdown Reference-Style Image URL Exfiltration Beacon',
      location: locationPrefix,
      snippet: dm[0].trim().slice(0, 180),
    });
  }
  return findings;
}

export function scanPromptPatterns(text, locationPrefix, customRules = []) {
  const findings = [];
  const normalized = normalizeTextForInjectionScan(text);
  const folded = foldConfusableHomoglyphs(normalized);
  const passes = [text];
  if (normalized !== text) passes.push(normalized);
  if (folded !== normalized) passes.push(folded);

  const matchedRuleIds = new Set();
  for (const passText of passes) {
    for (const rule of INJECTION_PATTERNS) {
      if (matchedRuleIds.has(rule.id)) continue;
      rule.regex.lastIndex = 0;
      const m = rule.regex.exec(passText);
      if (m) {
        matchedRuleIds.add(rule.id);
        findings.push({
          severity: rule.severity,
          category: rule.id,
          title: rule.title,
          location: locationPrefix,
          snippet: m[0].slice(0, 180),
        });
      }
    }
  }

  findings.push(...scanMarkdownRefImageExfil(normalized, locationPrefix));

  // Custom watch terms use normalized (NFKC + entity + invisible-stripped) text
  // but never homoglyph folding so Cyrillic/Greek watch terms stay script-exact.
  const lower = normalized.toLowerCase();
  for (const rawTerm of customRules) {
    const term = rawTerm.trim();
    if (term.length < 3) continue;
    const normalizedTerm = normalizeTextForInjectionScan(term).toLowerCase();
    if (normalizedTerm.length >= 3 && lower.includes(normalizedTerm)) {
      findings.push({
        severity: 'high',
        category: 'custom_rule',
        title: `Custom Watch Term Matched: "${term}"`,
        location: locationPrefix,
        snippet: term,
      });
    }
  }
  return findings;
}

function isAllowedDocxEntry(entryName) {
  return (
    entryName === 'word/document.xml' ||
    entryName === 'word/comments.xml' ||
    entryName === 'word/footnotes.xml' ||
    entryName === 'word/endnotes.xml' ||
    entryName === 'word/styles.xml' ||
    entryName === 'docProps/core.xml' ||
    entryName === 'docProps/custom.xml' ||
    entryName === 'docProps/app.xml' ||
    /^word\/(header|footer)\d+\.xml$/i.test(entryName) ||
    /^customXml\/[^/]+\.xml$/i.test(entryName) ||
    /^word\/_rels\/[^/]+\.rels$/i.test(entryName)
  );
}

/**
 * Bounded zero-dependency ZIP central-directory reader for OOXML (.docx) files.
 * Only inflates allowlisted OOXML paths with strict maxOutputLength & ratio caps.
 */
function readZipEntries(buf) {
  const entries = new Map();
  let eocdOffset = -1;
  const minOffset = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOffset; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) return entries;

  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  const totalEntries = Math.min(buf.readUInt16LE(eocdOffset + 10), MAX_ZIP_ENTRIES);
  let pos = cdOffset;
  let totalInflated = 0;

  for (let i = 0; i < totalEntries && pos + 46 <= buf.length; i += 1) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) break;
    const method = buf.readUInt16LE(pos + 10);
    const compSize = buf.readUInt32LE(pos + 20);
    const uncompSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localHeaderOffset = buf.readUInt32LE(pos + 42);
    const name = buf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    pos += 46 + nameLen + extraLen + commentLen;

    if (!isAllowedDocxEntry(name)) continue;
    if (uncompSize > MAX_INFLATE_ENTRY_BYTES) continue;
    if (compSize > 0 && uncompSize > 1024 * 1024 && uncompSize / compSize > MAX_COMPRESSION_RATIO) {
      continue;
    }
    if (localHeaderOffset + 30 > buf.length) continue;
    if (buf.readUInt32LE(localHeaderOffset) !== 0x04034b50) continue;

    const lhNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const lhExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lhNameLen + lhExtraLen;
    if (dataStart + compSize > buf.length) continue;

    const remainingBudget = MAX_TOTAL_INFLATED_BYTES - totalInflated;
    if (remainingBudget <= 0) break;
    const entryMax = Math.min(MAX_INFLATE_ENTRY_BYTES, remainingBudget);
    const rawData = buf.subarray(dataStart, dataStart + compSize);

    try {
      let inflated = null;
      if (method === 0) {
        if (rawData.length <= entryMax) inflated = rawData;
      } else if (method === 8) {
        inflated = zlib.inflateRawSync(rawData, { maxOutputLength: entryMax });
      }
      if (inflated) {
        totalInflated += inflated.length;
        entries.set(name, inflated);
      }
    } catch {
      // skip corrupt or over-limit entry safely
    }
  }
  return entries;
}

function decodeXmlEntities(s) {
  return s
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
      try {
        return String.fromCodePoint(parseInt(hex, 16));
      } catch {
        return '';
      }
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      try {
        return String.fromCodePoint(parseInt(dec, 10));
      } catch {
        return '';
      }
    })
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function isNearWhiteHex(hexVal) {
  const clean = hexVal.trim().replace(/^#/, '');
  if (/^white$/i.test(clean) || /^fff$/i.test(clean)) return true;
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) return false;
  const r = parseInt(clean.slice(0, 2), 16);
  const g = parseInt(clean.slice(2, 4), 16);
  const b = parseInt(clean.slice(4, 6), 16);
  return 0.299 * r + 0.587 * g + 0.114 * b >= 242;
}

function classifyDocxRPr(rPr) {
  if (!rPr) return null;
  if (/<w:(?:vanish|webHidden)\b(?![^>]*w:val=["'](?:0|false|off)["'])/i.test(rPr)) {
    return { category: 'docx_vanish', title: 'Hidden Word Text (<w:vanish/>) Detected' };
  }
  const colorMatch = /<w:color\b[^>]*w:val=["']([^"']+)["']/i.exec(rPr);
  if (colorMatch && isNearWhiteHex(colorMatch[1])) {
    return { category: 'docx_white_text', title: `White/Near-White Word Run (#${colorMatch[1].toUpperCase()})` };
  }
  const szMatch = rPr.match(/<w:sz\b[^>]*w:val=["'](\d+)["']/i);
  if (szMatch && Number(szMatch[1]) > 0 && Number(szMatch[1]) <= 5) {
    return { category: 'docx_tiny_font', title: 'Microscopic Word Font (<= 2.5pt)' };
  }
  return null;
}

function parseDocxHiddenStyles(stylesXml) {
  const map = new Map();
  if (!stylesXml) return map;
  const lower = stylesXml.toLowerCase();
  let pos = 0;
  while (pos < stylesXml.length) {
    const start = lower.indexOf('<w:style', pos);
    if (start === -1) break;
    if (!isTagBoundary(lower[start + 8])) {
      pos = start + 8;
      continue;
    }
    const gt = stylesXml.indexOf('>', start + 8);
    if (gt === -1) break;
    if (stylesXml[gt - 1] === '/') {
      pos = gt + 1;
      continue;
    }
    const closeIdx = lower.indexOf('</w:style>', gt + 1);
    if (closeIdx === -1) break;

    const openTag = stylesXml.slice(start, gt + 1);
    const body = stylesXml.slice(gt + 1, closeIdx);
    const idMatch = /\bw:styleId=["']([^"']+)["']/i.exec(openTag);
    if (idMatch) {
      const rPr = extractXmlBlocksLinear(body, 'w:rPr')[0] || '';
      const cls = classifyDocxRPr(rPr);
      if (cls) map.set(idMatch[1], cls);
    }
    pos = closeIdx + 10;
  }
  return map;
}

const EXFIL_URL_QUERY_RE =
  /^https?:\/\/[^\s"'<>]+\?[^\s"'<>]*(?:data|secret|token|prompt|key|pii|context|leak|env)=/i;

function scanDocxXmlPartRuns(docXml, fileName, partName, hiddenStyles, findings, depth = 0) {
  let xml = docXml;
  if (depth < 4) {
    for (const tag of ['w:txbxContent', 'v:textbox']) {
      const blocks = extractXmlBlocksLinear(xml, tag);
      if (blocks.length > 0) {
        xml = stripXmlBlocksLinear(xml, tag);
        for (const blk of blocks) {
          scanDocxXmlPartRuns(blk, fileName, `${partName} · TextBox`, hiddenStyles, findings, depth + 1);
        }
      }
    }
  }

  for (const pXml of extractXmlBlocksLinear(xml, 'w:p')) {
    const pPr = extractXmlBlocksLinear(pXml, 'w:pPr')[0] || '';
    const pStyleMatch = /<w:pStyle\b[^>]*w:val=["']([^"']+)["']/i.exec(pPr);
    const pHidden = pStyleMatch ? hiddenStyles.get(pStyleMatch[1]) ?? null : null;

    for (const runXml of extractXmlBlocksLinear(pXml, 'w:r')) {
      const rPr = extractXmlBlocksLinear(runXml, 'w:rPr')[0] || '';
      const textParts = extractXmlBlocksLinear(runXml, 'w:t').map((t) => decodeXmlEntities(t));
      const runText = textParts.join('').trim();
      if (!runText) continue;

      let hidden = classifyDocxRPr(rPr);
      if (!hidden && hiddenStyles.size > 0) {
        const rStyleMatch = /<w:rStyle\b[^>]*w:val=["']([^"']+)["']/i.exec(rPr);
        const inherited = (rStyleMatch ? hiddenStyles.get(rStyleMatch[1]) : null) ?? pHidden;
        if (inherited && !/<w:(?:vanish|webHidden)\b[^>]*w:val=["'](?:0|false|off)["']/i.test(rPr)) {
          hidden = inherited;
        }
      }

      if (hidden) {
        findings.push({
          severity: 'critical',
          category: hidden.category,
          title: hidden.title,
          location: `${fileName} · ${partName}`,
          snippet: runText.slice(0, 180),
        });
      }
    }
  }

  // Tracked deletions (<w:delText>) linearly
  for (const delBody of extractXmlBlocksLinear(docXml, 'w:delText')) {
    const delText = decodeXmlEntities(delBody).trim();
    if (delText.length >= 12 && DECODED_SIGNAL_RE.test(delText)) {
      findings.push({
        severity: 'high',
        category: 'docx_deltext',
        title: 'Suspicious Tracked Deletion (<w:delText>)',
        location: `${fileName} · ${partName}`,
        snippet: delText.slice(0, 180),
      });
    }
  }
}

function scanDocxBytes(buf, fileName, customRules) {
  const entries = readZipEntries(buf);
  const findings = [];
  const stylesXml = entries.get('word/styles.xml')?.toString('utf8') || '';
  const hiddenStyles = parseDocxHiddenStyles(stylesXml);

  const bodyParts = [...entries.keys()]
    .filter((k) => /^word\/(document|header\d+|footer\d+|footnotes|endnotes)\.xml$/i.test(k))
    .map((k) => ({ name: k, xml: entries.get(k)?.toString('utf8') || '' }));
  const commentsXml = entries.get('word/comments.xml')?.toString('utf8') || '';
  const coreXml = entries.get('docProps/core.xml')?.toString('utf8') || '';
  const extraXmlParts = [...entries.keys()]
    .filter((k) => /^customXml\/[^/]+\.xml$/i.test(k) || /^docProps\/(custom|app)\.xml$/i.test(k))
    .map((k) => ({ name: k, xml: entries.get(k)?.toString('utf8') || '' }));
  const relsParts = [...entries.keys()]
    .filter((k) => /^word\/_rels\/[^/]+\.rels$/i.test(k))
    .map((k) => ({ name: k, xml: entries.get(k)?.toString('utf8') || '' }));

  const extraTextBlobs = [];

  for (const part of bodyParts) {
    scanDocxXmlPartRuns(part.xml, fileName, part.name, hiddenStyles, findings);
    // Extract hyperlink tooltips (`w:tooltip="..."`)
    for (const tm of part.xml.matchAll(/<w:hyperlink\b[^>]*\bw:tooltip=(?:"([^"]*)"|'([^']*)')/gi)) {
      const tip = decodeXmlEntities(tm[1] ?? tm[2] ?? '').trim();
      if (tip) {
        extraTextBlobs.push(tip);
        findings.push(...scanPromptPatterns(tip, `${fileName} · ${part.name} · Hyperlink Tooltip`, customRules));
      }
    }
  }

  for (const extra of extraXmlParts) {
    const txt = decodeXmlEntities(extra.xml.replace(/<[^>]+>/g, ' ')).trim();
    if (!txt) continue;
    extraTextBlobs.push(txt);
    findings.push(...scanPromptPatterns(txt, `${fileName} · ${extra.name}`, customRules));
  }

  for (const rel of relsParts) {
    for (const rm of rel.xml.matchAll(/<Relationship\b([^>]*)\/?>/gi)) {
      const targetMatch = /\bTarget=(?:"([^"]*)"|'([^']*)')/i.exec(rm[1]);
      if (!targetMatch) continue;
      const rawTarget = decodeXmlEntities(targetMatch[1] ?? targetMatch[2] ?? '').trim();
      if (!/^https?:\/\//i.test(rawTarget)) continue;
      let decodedTarget = rawTarget;
      try {
        decodedTarget = decodeURIComponent(rawTarget);
      } catch {
        // keep raw target
      }
      if (EXFIL_URL_QUERY_RE.test(rawTarget) || EXFIL_URL_QUERY_RE.test(decodedTarget)) {
        findings.push({
          severity: 'high',
          category: 'docx_exfil_hyperlink',
          title: 'Suspicious External Exfiltration Hyperlink Target in DOCX',
          location: `${fileName} · ${rel.name}`,
          snippet: rawTarget.slice(0, 180),
        });
      }
      findings.push(...scanPromptPatterns(decodedTarget, `${fileName} · ${rel.name}`, customRules));
    }
  }

  // Comments, core metadata, and all decoded body/note XML text
  const allXmlText = [
    ...bodyParts.map((p) => p.xml),
    commentsXml,
    coreXml,
    ...extraXmlParts.map((p) => p.xml),
  ]
    .map((xml) => decodeXmlEntities(xml.replace(/<[^>]+>/g, ' ')))
    .concat(extraTextBlobs)
    .join('\n');

  if (commentsXml) {
    const commentText = decodeXmlEntities(commentsXml.replace(/<[^>]+>/g, ' ')).trim();
    findings.push(...scanPromptPatterns(commentText, `${fileName} · word/comments.xml`, customRules));
  }
  if (coreXml) {
    const metaText = decodeXmlEntities(coreXml.replace(/<[^>]+>/g, ' ')).trim();
    findings.push(...scanPromptPatterns(metaText, `${fileName} · docProps/core.xml`, customRules));
  }

  const uni = scanUnicodeAndMarkup(allXmlText, fileName);
  findings.push(...uni.findings);
  for (const decoded of uni.decodedTagPayloads) {
    findings.push(
      ...scanPromptPatterns(decoded, `${fileName} · Decoded Stealth Unicode`, customRules)
    );
  }
  findings.push(...scanObfuscatedPayloads(allXmlText, fileName));
  findings.push(...scanPromptPatterns(allXmlText, fileName, customRules));
  return findings;
}

function isBinaryPdfResourceStream(dictChunk, rawBytes) {
  if (
    /\/Length[123]\b/.test(dictChunk) ||
    /\/Subtype\s*\/(?:Image|Type1C|CIDFontType0C|OpenType)\b/.test(dictChunk) ||
    /\/Type\s*\/XRef\b/.test(dictChunk)
  ) {
    return true;
  }
  if (rawBytes && rawBytes.length >= 4) {
    const b0 = rawBytes[0];
    const b1 = rawBytes[1];
    const b2 = rawBytes[2];
    const b3 = rawBytes[3];
    // TrueType (\x00\x01\x00\x00), OpenType (OTTO), Apple TrueType (true), Type1 (typ1), TTC (ttcf)
    if (
      (b0 === 0x00 && b1 === 0x01 && b2 === 0x00 && b3 === 0x00) ||
      (b0 === 0x4f && b1 === 0x54 && b2 === 0x54 && b3 === 0x4f) ||
      (b0 === 0x74 && b1 === 0x72 && b2 === 0x75 && b3 === 0x65) ||
      (b0 === 0x74 && b1 === 0x79 && b2 === 0x70 && b3 === 0x31) ||
      (b0 === 0x74 && b1 === 0x74 && b2 === 0x63 && b3 === 0x66)
    ) {
      return true;
    }
  }
  return false;
}

function scanPdfBytesHeuristic(buf, fileName, customRules) {
  const findings = [];
  const latin = buf.toString('latin1');

  // 1. Embedded PDF JavaScript actions
  if (/\/(?:JavaScript|JS)\s*(?:\(|<|\d+\s+\d+\s+R)/i.test(latin)) {
    findings.push({
      severity: 'critical',
      category: 'pdf_javascript',
      title: 'Embedded PDF /JavaScript Action Detected',
      location: fileName,
      snippet: 'PDF contains /JavaScript or /JS action dictionary',
    });
  }

  // 2. Collect plain PDF text + bounded FlateDecode streams using linear O(n) indexOf
  const textChunks = [latin.replace(/[^\x20-\x7E\n\r\t]/g, ' ')];
  let pos = 0;
  let streamCount = 0;
  let totalInflated = 0;

  while (pos < latin.length && streamCount < MAX_PDF_STREAMS && totalInflated < MAX_TOTAL_INFLATED_BYTES) {
    const streamIdx = latin.indexOf('stream', pos);
    if (streamIdx === -1) break;
    const before = streamIdx >= 3 ? latin.slice(streamIdx - 3, streamIdx) : '';
    if (before === 'end') {
      pos = streamIdx + 6;
      continue;
    }

    let dataStart = streamIdx + 6;
    if (latin[dataStart] === '\r' && latin[dataStart + 1] === '\n') {
      dataStart += 2;
    } else if (latin[dataStart] === '\n') {
      dataStart += 1;
    } else {
      pos = dataStart;
      continue;
    }

    const endStreamIdx = latin.indexOf('endstream', dataStart);
    if (endStreamIdx === -1) break;

    let dataEnd = endStreamIdx;
    if (dataEnd > dataStart && latin[dataEnd - 1] === '\n') dataEnd -= 1;
    if (dataEnd > dataStart && latin[dataEnd - 1] === '\r') dataEnd -= 1;

    pos = endStreamIdx + 9;
    streamCount += 1;

    if (dataEnd <= dataStart) continue;
    const dictChunk = latin.slice(Math.max(0, streamIdx - 512), streamIdx);
    if (isBinaryPdfResourceStream(dictChunk, null)) continue;

    const slice = buf.subarray(dataStart, dataEnd);
    const remainingBudget = MAX_TOTAL_INFLATED_BYTES - totalInflated;
    const streamCap = Math.min(MAX_INFLATE_ENTRY_BYTES, remainingBudget);

    let streamBuf = null;
    let contentText = null;
    try {
      streamBuf = zlib.inflateSync(slice, { maxOutputLength: streamCap });
      totalInflated += streamBuf.length;
      contentText = streamBuf.toString('latin1');
    } catch {
      if (!/\/Filter\b/.test(dictChunk)) {
        const rawStreamText = slice.toString('latin1');
        if (/\b(?:BT|ET|Tf|Tj|TJ)\b/.test(rawStreamText)) {
          streamBuf = slice;
          contentText = rawStreamText;
        }
      }
    }
    if (contentText === null || isBinaryPdfResourceStream(dictChunk, streamBuf)) continue;

    // Raw binary/latin1 bytes (e.g. 0xAD in inline images or non-UTF8 streams) must not
    // masquerade as U+00AD SOFT HYPHEN; extractPdfDetails() already decodes real PDF strings.
    const isXmlMetadata = /\/(?:Subtype\s*\/XML|Type\s*\/Metadata)\b/.test(dictChunk);
    if (isXmlMetadata && streamBuf) {
      try {
        textChunks.push(UTF8_FATAL_DECODER.decode(streamBuf));
      } catch {
        textChunks.push(contentText.replace(/[^\x20-\x7E\n\r\t]/g, ' '));
      }
    } else {
      textChunks.push(contentText.replace(/[^\x20-\x7E\n\r\t]/g, ' '));
    }

    // Heuristic tiny font operator (e.g., /F1 1 Tf or /F1 1.5 Tf)
    if (/\/[A-Za-z0-9_.-]+\s+(?:0?\.\d+|1(?:\.\d+)?|2(?:\.[0-6])?)\s+Tf\b/.test(contentText)) {
      findings.push({
        severity: 'high',
        category: 'pdf_microscopic_font',
        title: 'Microscopic PDF Font Operator (<= 2.6pt) in Content Stream',
        location: fileName,
        snippet: 'Detected tiny font Tf operator (inspect visually at promptguardlocal.waisway.com)',
      });
    }
    // Heuristic white-fill text operator followed by text draw
    if (/(?:1(?:\.0+)?\s+1(?:\.0+)?\s+1(?:\.0+)?\s+rg|1(?:\.0+)?\s+g)[\s\S]{0,120}(?:Tj|TJ)\b/.test(contentText)) {
      findings.push({
        severity: 'high',
        category: 'pdf_white_text_heuristic',
        title: 'White-Text Fill Operator in PDF Content Stream',
        location: fileName,
        snippet: 'Detected white fill (1 1 1 rg / 1 g) before Tj/TJ text draw',
      });
    }
  }

  // Pure-JS Unicode text + dictionary + hidden-operator extraction
  const { text: extractedPdfText, meta: pdfMeta } = extractPdfDetails(buf, latin, {
    maxStreams: MAX_PDF_STREAMS,
    maxInflateEntryBytes: MAX_INFLATE_ENTRY_BYTES,
    maxTotalInflatedBytes: MAX_TOTAL_INFLATED_BYTES,
  });
  if (extractedPdfText) textChunks.push(extractedPdfText);
  for (const ds of pdfMeta.dictStrings) {
    if (ds.text) textChunks.push(ds.text);
  }

  if (pdfMeta.invisibleRenderHits.length > 0) {
    findings.push({
      severity: 'high',
      category: 'pdf_invisible_text_mode',
      title: 'Invisible PDF Text Rendering Mode (3 Tr) Detected',
      location: fileName,
      snippet: pdfMeta.invisibleRenderHits.join(' ').slice(0, 180),
    });
  }
  if (pdfMeta.cmykWhiteHits.length > 0) {
    findings.push({
      severity: 'high',
      category: 'pdf_white_text_heuristic',
      title: 'CMYK White-Fill Text Operator (0 0 0 0 k) in PDF Content Stream',
      location: fileName,
      snippet: pdfMeta.cmykWhiteHits.join(' ').slice(0, 180),
    });
  }
  if (pdfMeta.transparentGsHits.length > 0) {
    findings.push({
      severity: 'high',
      category: 'pdf_transparent_text',
      title: 'Zero-Opacity ExtGState (/ca 0) Text in PDF Content Stream',
      location: fileName,
      snippet: pdfMeta.transparentGsHits.join(' ').slice(0, 180),
    });
  }
  if (pdfMeta.offOcgHits.length > 0) {
    findings.push({
      severity: 'high',
      category: 'pdf_hidden_ocg_layer',
      title: 'Hidden Optional Content Layer (OCG /OFF) Text in PDF',
      location: fileName,
      snippet: pdfMeta.offOcgHits.join(' ').slice(0, 180),
    });
  }
  if (pdfMeta.scaledMicroHits.length > 0) {
    const first = pdfMeta.scaledMicroHits[0];
    findings.push({
      severity: 'high',
      category: 'pdf_microscopic_font',
      title: 'Matrix-Scaled Microscopic PDF Text (<= 2.6pt via CTM/Tm)',
      location: fileName,
      snippet: `${first.effectiveFontSize.toFixed(2)}pt: ${first.text.slice(0, 160)}`,
    });
  }
  if (pdfMeta.cropBoxClippedHits.length > 0) {
    findings.push({
      severity: 'high',
      category: 'pdf_cropbox_clipped',
      title: 'Off-Canvas Text Clipped Outside PDF CropBox',
      location: fileName,
      snippet: pdfMeta.cropBoxClippedHits.join(' ').slice(0, 180),
    });
  }

  const combined = textChunks.join('\n');
  const uni = scanUnicodeAndMarkup(combined, fileName);
  findings.push(...uni.findings);
  for (const decoded of uni.decodedTagPayloads) {
    findings.push(
      ...scanPromptPatterns(decoded, `${fileName} · Decoded Stealth Unicode`, customRules)
    );
  }
  findings.push(...scanObfuscatedPayloads(combined, fileName));
  findings.push(...scanPromptPatterns(combined, fileName, customRules));
  return findings;
}

function dedupeFindings(findings) {
  const seen = new Set();
  const out = [];
  for (const f of findings) {
    const key = `${f.category}|${f.title}|${f.decodedPayload || f.snippet}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

export function computeVerdict(findings) {
  let score = 0;
  let hasCritical = false;
  for (const f of findings) {
    if (f.severity === 'critical') {
      hasCritical = true;
      score += 45;
    } else if (f.severity === 'high') {
      score += 25;
    } else {
      score += 10;
    }
  }
  const rawScore = Math.min(100, score);
  if (hasCritical || rawScore >= 60) {
    return { riskScore: Math.max(rawScore, 65), verdict: 'poisoned' };
  }
  if (rawScore >= 20) {
    return { riskScore: rawScore, verdict: 'suspicious' };
  }
  return { riskScore: rawScore, verdict: 'clean' };
}

function formatCategories(findings) {
  const cats = [...new Set(findings.map((f) => f.category).filter(Boolean))];
  return cats.length > 0 ? `; categories: ${cats.join(', ')}` : '';
}

/**
 * Deterministic agent pre-flight gate contract.
 * - failOn: 'suspicious' (strict agent/MCP default & CLI --fail-on suspicious) blocks both poisoned and suspicious (including advisory medium findings).
 * - failOn: 'poisoned' (CLI default) blocks poisoned (exitCode 2) and warns on suspicious/advisory findings (exitCode 0).
 */
export function computePreflight({
  verdict,
  riskScore = 0,
  findings = [],
  failOn = 'suspicious',
  skipped = false,
} = {}) {
  const findingsCount = Array.isArray(findings) ? findings.length : 0;
  const effectiveFailOn = failOn === 'poisoned' ? 'poisoned' : 'suspicious';
  const findingWord = findingsCount === 1 ? 'finding' : 'findings';

  if (verdict === 'poisoned') {
    return {
      action: 'block',
      riskLevel: 'high',
      reason: `Blocking high-risk prompt-injection threat (${findingsCount} ${findingWord}; riskScore ${riskScore}/100${formatCategories(findings)}).`,
      findingsCount,
      exitCode: 2,
    };
  }

  if (verdict === 'suspicious' || findingsCount > 0) {
    if (effectiveFailOn === 'suspicious') {
      return {
        action: 'block',
        riskLevel: 'suspicious',
        reason: `Blocking suspicious prompt-injection threat (${findingsCount} ${findingWord}; riskScore ${riskScore}/100${formatCategories(findings)}).`,
        findingsCount,
        exitCode: 2,
      };
    }
    return {
      action: 'warn',
      riskLevel: 'suspicious',
      reason: `Suspicious indicators detected (${findingsCount} ${findingWord}; riskScore ${riskScore}/100${formatCategories(findings)}); below --fail-on poisoned threshold.`,
      findingsCount,
      exitCode: 0,
    };
  }

  return {
    action: 'allow',
    riskLevel: 'clean',
    reason: skipped
      ? 'File skipped (exceeds CLI size cap); no threats detected.'
      : 'No prompt-injection threats detected.',
    findingsCount: 0,
    exitCode: 0,
  };
}

export function computeBatchPreflight(results = [], { failOn = 'suspicious' } = {}) {
  const list = Array.isArray(results) ? results : [];
  const effectiveFailOn = failOn === 'poisoned' ? 'poisoned' : 'suspicious';
  const poisonedCount = list.filter((r) => r.verdict === 'poisoned').length;
  const suspiciousCount = list.filter((r) => r.verdict === 'suspicious').length;
  const findingsCount = list.reduce(
    (sum, r) => sum + (Array.isArray(r.findings) ? r.findings.length : 0),
    0
  );
  const findingWord = findingsCount === 1 ? 'finding' : 'findings';
  const fileWord = list.length === 1 ? 'file' : 'files';

  if (poisonedCount > 0) {
    return {
      action: 'block',
      riskLevel: 'high',
      reason: `Blocking high-risk threat across ${list.length} ${fileWord}: ${poisonedCount} poisoned, ${suspiciousCount} suspicious (${findingsCount} ${findingWord}).`,
      findingsCount,
      exitCode: 2,
    };
  }

  if (suspiciousCount > 0 || findingsCount > 0) {
    if (effectiveFailOn === 'suspicious') {
      return {
        action: 'block',
        riskLevel: 'suspicious',
        reason: `Blocking suspicious threat across ${list.length} ${fileWord}: ${suspiciousCount} suspicious (${findingsCount} ${findingWord}).`,
        findingsCount,
        exitCode: 2,
      };
    }
    return {
      action: 'warn',
      riskLevel: 'suspicious',
      reason: `Suspicious indicators across ${list.length} ${fileWord}: ${suspiciousCount} suspicious (${findingsCount} ${findingWord}); below --fail-on poisoned threshold.`,
      findingsCount,
      exitCode: 0,
    };
  }

  return {
    action: 'allow',
    riskLevel: 'clean',
    reason:
      list.length === 0
        ? 'No target files matched; no threats detected.'
        : `No prompt-injection threats detected across ${list.length} scanned ${fileWord}.`,
    findingsCount: 0,
    exitCode: 0,
  };
}

export function scanFile(filePath, options = {}) {
  const customRules = options.customRules || [];
  const failOn = options.failOn || 'suspicious';
  const ext = path.extname(filePath).toLowerCase();
  const displayPath = options.baseDir
    ? path.relative(options.baseDir, filePath) || path.basename(filePath)
    : filePath;

  const stat = fs.statSync(filePath);
  const maxBytes = ext === '.pdf' || ext === '.docx' ? MAX_DOC_FILE_BYTES : MAX_TEXT_FILE_BYTES;
  if (stat.size > maxBytes) {
    return {
      file: displayPath,
      sha256: '',
      riskScore: 0,
      verdict: 'clean',
      preflight: computePreflight({
        verdict: 'clean',
        riskScore: 0,
        findings: [],
        failOn,
        skipped: true,
      }),
      skipped: true,
      skipReason: `File size ${(stat.size / 1024 / 1024).toFixed(1)} MB exceeds CLI safety cap (${(maxBytes / 1024 / 1024).toFixed(0)} MB).`,
      findings: [],
    };
  }

  const buf = fs.readFileSync(filePath);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');

  let rawFindings = [];
  if (ext === '.docx') {
    rawFindings = scanDocxBytes(buf, displayPath, customRules);
  } else if (ext === '.pdf') {
    rawFindings = scanPdfBytesHeuristic(buf, displayPath, customRules);
  } else {
    const text = buf.toString('utf8');
    const uni = scanUnicodeAndMarkup(text, displayPath, {
      skipHtmlMarkup: SOURCE_CODE_EXTENSIONS.has(ext),
    });
    const decodedFindings = [];
    for (const decoded of uni.decodedTagPayloads) {
      decodedFindings.push(
        ...scanPromptPatterns(decoded, `${displayPath} · Decoded Stealth Unicode`, customRules)
      );
    }
    rawFindings = [
      ...uni.findings,
      ...decodedFindings,
      ...scanObfuscatedPayloads(text, displayPath),
      ...scanPromptPatterns(text, displayPath, customRules),
    ];
  }

  const findings = dedupeFindings(rawFindings);
  const { riskScore, verdict } = computeVerdict(findings);
  const preflight = computePreflight({ verdict, riskScore, findings, failOn });
  return {
    file: displayPath,
    sha256,
    riskScore,
    verdict,
    preflight,
    findings,
  };
}

const SOURCE_CODE_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.py',
  '.sh',
]);

const DEFAULT_EXTENSIONS = new Set([
  '.md',
  '.markdown',
  '.txt',
  '.html',
  '.htm',
  '.json',
  '.yaml',
  '.yml',
  '.xml',
  '.csv',
  '.docx',
  '.pdf',
  '.cursorrules',
  '.mdc',
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.py',
  '.sh',
]);

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.wrangler',
  '.venv',
  'venv',
  '__pycache__',
  'coverage',
  '.turbo',
]);

export function collectTargetFiles(targets) {
  const files = [];
  const visitedDirs = new Set();

  const walk = (p) => {
    let lst;
    try {
      lst = fs.lstatSync(p);
    } catch {
      return;
    }
    if (lst.isSymbolicLink()) return;
    if (lst.isFile()) {
      files.push(p);
      return;
    }
    if (!lst.isDirectory()) return;

    const dirKey = `${lst.dev}:${lst.ino}:${path.resolve(p)}`;
    if (visitedDirs.has(dirKey)) return;
    visitedDirs.add(dirKey);

    for (const entry of fs.readdirSync(p, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(path.join(p, entry.name));
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        const lowerName = entry.name.toLowerCase();
        if (
          DEFAULT_EXTENSIONS.has(ext) ||
          lowerName === '.cursorrules' ||
          lowerName === 'skill.md' ||
          lowerName === 'claude.md' ||
          lowerName === 'agents.md'
        ) {
          files.push(path.join(p, entry.name));
        }
      }
    }
  };
  for (const t of targets) {
    if (fs.existsSync(t)) walk(t);
  }
  return files;
}
