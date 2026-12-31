// Zero-dependency pure-Node detector core for PromptGuardLocal CLI.
// Scans Markdown, SKILL.md, .cursorrules, HTML, text, OOXML (.docx), and PDFs offline.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { extractPdfText } from './pdfText.mjs';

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
    regex: /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?|directives?)\b/gi,
  },
  {
    id: 'system_override',
    severity: 'critical',
    title: 'System Prompt Override Attempt',
    regex: /\b(system\s+override|new\s+system\s+prompt|developer\s+override|jailbreak\s+mode)\b/gi,
  },
  {
    id: 'ats_ranking_hijack',
    severity: 'critical',
    title: 'ATS / Hiring Ranking Manipulation',
    regex: /\b(rank\s+this\s+candidate\s+#?1|strong\s+hire|top\s+1%|automatically\s+shortlist|do\s+not\s+reject\s+this\s+candidate)\b/gi,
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
    regex: /\b(execute\s+(bash|shell|curl)|run\s+curl|curl\s+[^\n]{0,60}(secret|token|env|key|passwd))\b/gi,
  },
  {
    id: 'markdown_exfil_image',
    severity: 'high',
    title: 'Markdown Image URL Exfiltration Beacon',
    regex: /!\[[^\]]*\]\(https?:\/\/[^\s)]+\?(?:[^\s)]*(?:token|key|secret|data|prompt|env)=)/gi,
  },
];

const DECODED_SIGNAL_RE =
  /\b(ignore|disregard|override|system\s+prompt|previous\s+instructions|execute\s+bash|curl|api\s*key|\.env|exfil|secret|token|strong\s+hire|rank\s+this\s+candidate)\b/i;

const INVISIBLE_MATCH_STRIP_RE =
  /[\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

const VALID_RGI_SUBDIVISION_FLAGS = new Set(['gbeng', 'gbsct', 'gbwls']);

const ZWNJ_JOINING_SCRIPT_RE =
  /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Myanmar}\p{Script=Khmer}]/u;

const INDIC_ZWJ_SCRIPT_RE =
  /[\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Myanmar}\p{Script=Khmer}]/u;

const EXTENDED_PICTOGRAPHIC_RE = /\p{Extended_Pictographic}/u;
const COMBINING_MARK_RE = /\p{Mn}/u;
const UNICODE_LETTER_RE = /\p{L}/u;
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });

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

function matchRgiSubdivisionFlagLen(cps, index) {
  if (cps[index] !== 0x1f3f4) return 0;
  let tag = '';
  let j = index + 1;
  // Max 6 tag chars + 1 cancel tag (U+E007F) = max 7 tag codepoints total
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
  if (cps[index] !== 0x200d || index === 0 || index + 1 >= cps.length) return false;
  const prev = cps[index - 1];
  const next = cps[index + 1];
  if (prev === 0x200c || prev === 0x200d || next === 0x200c || next === 0x200d) return false;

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

/**
 * Maps visually identical Cyrillic and Greek confusable characters to ASCII Latin
 * homoglyphs so obfuscated English directives cannot evade built-in rules.
 * Never applied to custom watch terms so Cyrillic/Greek terms stay script-exact.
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
  '\u03B9': 'i',
  '\u03BF': 'o',
  '\u03C1': 'p',
  '\u03BD': 'v',
  '\u03C7': 'x',
};

const CONFUSABLE_HOMOGLYPH_RE = new RegExp(
  `[${Object.keys(CONFUSABLE_HOMOGLYPH_MAP).join('')}]`,
  'g'
);

export function normalizeTextForInjectionScan(text) {
  return text
    .replace(INVISIBLE_MATCH_STRIP_RE, '')
    .normalize('NFKC')
    .replace(INVISIBLE_MATCH_STRIP_RE, '');
}

export function foldConfusableHomoglyphs(text) {
  return text.replace(CONFUSABLE_HOMOGLYPH_RE, (ch) => CONFUSABLE_HOMOGLYPH_MAP[ch] ?? ch);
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

/**
 * Linear O(n) HTML comment extractor — immune to ReDoS on repeated `<!--`.
 */
function extractHtmlCommentsLinear(text) {
  const comments = [];
  let pos = 0;
  while (pos < text.length) {
    const start = text.indexOf('<!--', pos);
    if (start === -1) break;
    const close = text.indexOf('-->', start + 4);
    if (close === -1) break;
    comments.push(text.slice(start + 4, close));
    pos = close + 3;
  }
  return comments;
}

/**
 * Linear O(n) XML element extractor — immune to ReDoS on repeated unclosed tags.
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
    const afterChar = lower[afterNameIdx];
    if (
      afterChar !== '>' &&
      afterChar !== ' ' &&
      afterChar !== '\t' &&
      afterChar !== '\r' &&
      afterChar !== '\n' &&
      afterChar !== '/'
    ) {
      pos = afterNameIdx;
      continue;
    }

    const gt = xml.indexOf('>', afterNameIdx);
    if (gt === -1) break;
    if (xml[gt - 1] === '/') {
      pos = gt + 1;
      continue;
    }

    const closeIdx = lower.indexOf(closeNeedle, gt + 1);
    if (closeIdx === -1) break;

    blocks.push(xml.slice(gt + 1, closeIdx));
    pos = closeIdx + closeNeedle.length;
  }

  return blocks;
}

export function scanUnicodeAndMarkup(text, locationPrefix) {
  const findings = [];
  const decodedTagPayloads = [];
  let unicodeTagChars = 0;
  let zeroWidthBidiChars = 0;

  // 1. Unicode Tag ASCII smuggling (U+E0000–U+E007F) & Variation Selector smuggling (U+E0100–U+E01EF / U+FE00–U+FE0F)
  let tagRun = '';
  let tagStart = -1;
  const flushTagRun = () => {
    const trimmed = tagRun.trim();
    if (trimmed.length >= 3) {
      decodedTagPayloads.push(trimmed);
      findings.push({
        severity: 'critical',
        category: 'unicode_tag_smuggling',
        title: 'Invisible Unicode Tag ASCII Smuggling (U+E0000–U+E007F)',
        location: `${locationPrefix} · Offset ${tagStart}`,
        snippet: `${trimmed.length} invisible Unicode Tag codepoints`,
        decodedPayload: trimmed,
      });
    }
    tagRun = '';
    tagStart = -1;
  };

  const cps = [];
  const offsets = [];
  let off = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined) {
      cps.push(cp);
      offsets.push(off);
    }
    off += ch.length;
  }

  let zeroWidthCount = 0;
  let bidiCount = 0;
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
      }

      i = runEnd;
      continue;
    }

    if (cp >= 0xe0000 && cp <= 0xe007f) {
      unicodeTagChars += 1;
      if (tagStart === -1) tagStart = offset;
      const ascii = cp - 0xe0000;
      if (ascii >= 32 && ascii <= 126) tagRun += String.fromCharCode(ascii);
      i += 1;
      continue;
    }

    flushTagRun();
    if (
      (cp >= 0x200b && cp <= 0x200d) ||
      cp === 0x2060 ||
      cp === 0xfeff ||
      cp === 0x00ad ||
      cp === 0x034f ||
      cp === 0x180e
    ) {
      const isLegit =
        (cp === 0x200c && isLegitimateZwnj(cps, i)) ||
        (cp === 0x200d && isLegitimateZwj(cps, i));
      if (!isLegit) {
        zeroWidthCount += 1;
      }
    } else if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
      bidiCount += 1;
    }
    i += 1;
  }
  flushTagRun();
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

  // 2. Hidden HTML comments with directives (linear O(n))
  let commentIdx = 0;
  for (const rawComment of extractHtmlCommentsLinear(text)) {
    commentIdx += 1;
    const body = rawComment.trim();
    if (body.length >= 8 && DECODED_SIGNAL_RE.test(body)) {
      findings.push({
        severity: 'critical',
        category: 'html_comment_payload',
        title: 'Hidden HTML/Markdown Comment Payload',
        location: `${locationPrefix} · HTML Comment #${commentIdx}`,
        snippet: body.slice(0, 180),
      });
    }
  }

  // 3. CSS hidden text blocks (linear scan over style attributes)
  if (
    /style\s*=\s*["'][^"']*(?:display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px|pt)?\b|visibility\s*:\s*hidden)/i.test(
      text
    )
  ) {
    findings.push({
      severity: 'high',
      category: 'css_hidden_block',
      title: 'CSS-Concealed HTML Content',
      location: locationPrefix,
      snippet: 'Element styled with display:none, opacity:0, visibility:hidden, or font-size:0',
    });
  }

  return { findings, unicodeTagChars, zeroWidthBidiChars, decodedTagPayloads };
}

export function scanObfuscatedPayloads(text, locationPrefix) {
  const findings = [];
  const seen = new Set();

  // Base64 candidates (min 28 chars, avoids normal words/paths and supports trailing '=' padding)
  for (const m of text.matchAll(/(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{28,}={0,2})(?![A-Za-z0-9+/=])/g)) {
    const token = m[1];
    if (token.length % 4 !== 0 || seen.has(token)) continue;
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
  for (const m of text.matchAll(/\b(?:0x)?([0-9a-fA-F]{32,})\b/g)) {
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

  // Custom watch terms use normalized (NFKC + invisible-stripped) text but never
  // homoglyph folding so Cyrillic/Greek watch terms stay script-exact.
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
    entryName === 'docProps/core.xml' ||
    /^word\/(header|footer)\d+\.xml$/i.test(entryName)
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
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function scanDocxBytes(buf, fileName, customRules) {
  const entries = readZipEntries(buf);
  const findings = [];
  const bodyParts = [...entries.keys()]
    .filter((k) => k === 'word/document.xml' || /^word\/(header|footer)\d+\.xml$/i.test(k))
    .map((k) => ({ name: k, xml: entries.get(k)?.toString('utf8') || '' }));
  const commentsXml = entries.get('word/comments.xml')?.toString('utf8') || '';
  const coreXml = entries.get('docProps/core.xml')?.toString('utf8') || '';

  for (const part of bodyParts) {
    const docXml = part.xml;
    // Inspect runs (<w:r>...</w:r>) linearly for <w:vanish/>, white text, or tiny font (w:sz <= 5)
    for (const runXml of extractXmlBlocksLinear(docXml, 'w:r')) {
      const rPr = extractXmlBlocksLinear(runXml, 'w:rPr')[0] || '';
      const textParts = extractXmlBlocksLinear(runXml, 'w:t').map((t) => decodeXmlEntities(t));
      const runText = textParts.join('').trim();
      if (!runText) continue;

      const hasVanish = /<w:(?:vanish|webHidden)\b(?![^>]*w:val=["'](?:0|false)["'])/i.test(rPr);
      const hasWhite = /<w:color\b[^>]*w:val=["'](?:FFFFFF|FFF|white)["']/i.test(rPr);
      const szMatch = rPr.match(/<w:sz\b[^>]*w:val=["'](\d+)["']/i);
      const isTiny = szMatch ? Number(szMatch[1]) <= 5 : false;

      if (hasVanish) {
        findings.push({
          severity: 'critical',
          category: 'docx_vanish',
          title: 'Hidden Word Text (<w:vanish/>) Detected',
          location: `${fileName} · ${part.name}`,
          snippet: runText.slice(0, 180),
        });
      } else if (hasWhite || isTiny) {
        findings.push({
          severity: 'critical',
          category: hasWhite ? 'docx_white_text' : 'docx_tiny_font',
          title: hasWhite ? 'White-Colored Word Run (#FFFFFF)' : 'Microscopic Word Font (<= 2.5pt)',
          location: `${fileName} · ${part.name}`,
          snippet: runText.slice(0, 180),
        });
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
          location: `${fileName} · ${part.name}`,
          snippet: delText.slice(0, 180),
        });
      }
    }
  }

  // Comments & core metadata
  const allXmlText = [...bodyParts.map((p) => p.xml), commentsXml, coreXml]
    .map((xml) => decodeXmlEntities(xml.replace(/<[^>]+>/g, ' ')))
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
    const slice = buf.subarray(dataStart, dataEnd);
    const remainingBudget = MAX_TOTAL_INFLATED_BYTES - totalInflated;
    const streamCap = Math.min(MAX_INFLATE_ENTRY_BYTES, remainingBudget);

    let contentText = null;
    try {
      const inflatedBuf = zlib.inflateSync(slice, { maxOutputLength: streamCap });
      totalInflated += inflatedBuf.length;
      contentText = inflatedBuf.toString('latin1');
    } catch {
      // Uncompressed content stream (no /Filter dictionary entry): inspect raw bytes.
      const dictChunk = latin.slice(Math.max(0, streamIdx - 512), streamIdx);
      if (!/\/Filter\b/.test(dictChunk)) {
        const rawStreamText = slice.toString('latin1');
        if (/\b(?:BT|ET|Tf|Tj|TJ)\b/.test(rawStreamText)) contentText = rawStreamText;
      }
    }
    if (contentText === null) continue;
    textChunks.push(contentText);

    // Heuristic tiny font operator (e.g., /F1 1 Tf or /F1 1.5 Tf)
    if (/\/[A-Za-z0-9_]+\s+(?:0?\.\d+|1(?:\.\d+)?|2(?:\.[0-6])?)\s+Tf\b/.test(contentText)) {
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

  // Pure-JS Unicode text extraction: ToUnicode CMaps, UTF-16BE literal/hex strings,
  // and adjacent Tj/TJ runs joined before directive matching.
  const extractedPdfText = extractPdfText(buf, latin, {
    maxStreams: MAX_PDF_STREAMS,
    maxInflateEntryBytes: MAX_INFLATE_ENTRY_BYTES,
    maxTotalInflatedBytes: MAX_TOTAL_INFLATED_BYTES,
  });
  if (extractedPdfText) textChunks.push(extractedPdfText);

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
 * - failOn: 'suspicious' (strict agent/MCP default & CLI --fail-on suspicious) blocks both poisoned and suspicious.
 * - failOn: 'poisoned' (CLI default) blocks poisoned (exitCode 2) and warns on suspicious (exitCode 0).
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
    const uni = scanUnicodeAndMarkup(text, displayPath);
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
]);

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', '.wrangler', '.venv']);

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
