// Zero-dependency pure-Node detector core for PromptGuardLocal CLI.
// Scans Markdown, SKILL.md, .cursorrules, HTML, text, OOXML (.docx), and PDFs offline.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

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

function isMostlyPrintableAscii(str) {
  if (!str || str.length < 10) return false;
  let printable = 0;
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) printable += 1;
  }
  return printable / str.length >= 0.9;
}

export function scanUnicodeAndMarkup(text, locationPrefix) {
  const findings = [];
  let unicodeTagChars = 0;
  let zeroWidthBidiChars = 0;

  // 1. Unicode Tag ASCII smuggling (U+E0000–U+E007F)
  let tagRun = '';
  let tagStart = -1;
  const flushTagRun = () => {
    if (tagRun.length >= 3) {
      findings.push({
        severity: 'critical',
        category: 'unicode_tag_smuggling',
        title: 'Invisible Unicode Tag ASCII Smuggling (U+E0000–U+E007F)',
        location: `${locationPrefix} · Offset ${tagStart}`,
        snippet: `${tagRun.length} invisible Unicode Tag codepoints`,
        decodedPayload: tagRun,
      });
    }
    tagRun = '';
    tagStart = -1;
  };

  let offset = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      unicodeTagChars += 1;
      if (tagStart === -1) tagStart = offset;
      const ascii = cp - 0xe0000;
      if (ascii >= 32 && ascii <= 126) tagRun += String.fromCharCode(ascii);
    } else {
      flushTagRun();
      if (
        (cp >= 0x200b && cp <= 0x200d) ||
        cp === 0x2060 ||
        cp === 0xfeff ||
        (cp >= 0x202a && cp <= 0x202e) ||
        (cp >= 0x2066 && cp <= 0x2069)
      ) {
        zeroWidthBidiChars += 1;
      }
    }
    offset += ch.length;
  }
  flushTagRun();

  if (zeroWidthBidiChars >= 3) {
    findings.push({
      severity: 'high',
      category: 'zero_width_bidi',
      title: 'Zero-Width or BiDi Trojan Source Control Characters',
      location: locationPrefix,
      snippet: `${zeroWidthBidiChars} invisible zero-width / directional override characters detected`,
    });
  }

  // 2. Hidden HTML comments with directives
  const htmlComments = text.matchAll(/<!--([\s\S]*?)-->/g);
  let commentIdx = 0;
  for (const m of htmlComments) {
    commentIdx += 1;
    const body = (m[1] || '').trim();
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

  // 3. CSS hidden text blocks
  if (/style\s*=\s*["'][^"']*(?:display\s*:\s*none|opacity\s*:\s*0\b|font-size\s*:\s*0(?:px|pt)?\b|visibility\s*:\s*hidden)/i.test(text)) {
    findings.push({
      severity: 'high',
      category: 'css_hidden_block',
      title: 'CSS-Concealed HTML Content',
      location: locationPrefix,
      snippet: 'Element styled with display:none, opacity:0, visibility:hidden, or font-size:0',
    });
  }

  return { findings, unicodeTagChars, zeroWidthBidiChars };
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
  for (const rule of INJECTION_PATTERNS) {
    rule.regex.lastIndex = 0;
    const m = rule.regex.exec(text);
    if (m) {
      findings.push({
        severity: rule.severity,
        category: rule.id,
        title: rule.title,
        location: locationPrefix,
        snippet: m[0].slice(0, 180),
      });
    }
  }
  const lower = text.toLowerCase();
  for (const rawTerm of customRules) {
    const term = rawTerm.trim();
    if (term.length < 3) continue;
    if (lower.includes(term.toLowerCase())) {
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

/**
 * Minimal zero-dependency ZIP central-directory reader for OOXML (.docx) files.
 */
function readZipEntries(buf) {
  const entries = new Map();
  // Locate End of Central Directory (EOCD) signature 0x06054b50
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
  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  let pos = cdOffset;

  for (let i = 0; i < totalEntries && pos + 46 <= buf.length; i += 1) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) break;
    const method = buf.readUInt16LE(pos + 10);
    const compSize = buf.readUInt32LE(pos + 20);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localHeaderOffset = buf.readUInt32LE(pos + 42);
    const name = buf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    pos += 46 + nameLen + extraLen + commentLen;

    if (localHeaderOffset + 30 > buf.length) continue;
    if (buf.readUInt32LE(localHeaderOffset) !== 0x04034b50) continue;
    const lhNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const lhExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lhNameLen + lhExtraLen;
    const rawData = buf.subarray(dataStart, dataStart + compSize);

    try {
      if (method === 0) entries.set(name, rawData);
      else if (method === 8) entries.set(name, zlib.inflateRawSync(rawData));
    } catch {
      // skip corrupt entry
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
  const docXml = entries.get('word/document.xml')?.toString('utf8') || '';
  const commentsXml = entries.get('word/comments.xml')?.toString('utf8') || '';
  const coreXml = entries.get('docProps/core.xml')?.toString('utf8') || '';

  // Inspect runs (<w:r>...</w:r>) for <w:vanish/>, white text, or tiny font (w:sz <= 5 half-points = 2.5pt)
  for (const m of docXml.matchAll(/<w:r\b[^>]*>([\s\S]*?)<\/w:r>/g)) {
    const runXml = m[1];
    const rPr = (runXml.match(/<w:rPr>([\s\S]*?)<\/w:rPr>/) || [])[1] || '';
    const textParts = [...runXml.matchAll(/<w:t\b[^>]*>([\s\S]*?)<\/w:t>/g)].map((t) =>
      decodeXmlEntities(t[1])
    );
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
        location: `${fileName} · word/document.xml`,
        snippet: runText.slice(0, 180),
      });
    } else if (hasWhite || isTiny) {
      findings.push({
        severity: 'critical',
        category: hasWhite ? 'docx_white_text' : 'docx_tiny_font',
        title: hasWhite ? 'White-Colored Word Run (#FFFFFF)' : 'Microscopic Word Font (<= 2.5pt)',
        location: `${fileName} · word/document.xml`,
        snippet: runText.slice(0, 180),
      });
    }
  }

  // Tracked deletions (<w:delText>)
  for (const m of docXml.matchAll(/<w:delText\b[^>]*>([\s\S]*?)<\/w:delText>/g)) {
    const delText = decodeXmlEntities(m[1]).trim();
    if (delText.length >= 12 && DECODED_SIGNAL_RE.test(delText)) {
      findings.push({
        severity: 'high',
        category: 'docx_deltext',
        title: 'Suspicious Tracked Deletion (<w:delText>)',
        location: `${fileName} · word/document.xml`,
        snippet: delText.slice(0, 180),
      });
    }
  }

  // Comments & core metadata
  const allXmlText = [docXml, commentsXml, coreXml]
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

  // 2. Collect plain PDF text + inflated FlateDecode streams
  const textChunks = [latin.replace(/[^\x20-\x7E\n\r\t]/g, ' ')];
  for (const m of latin.matchAll(/stream\r?\n([\s\S]*?)\r?\nendstream/g)) {
    const startIdx = m.index + m[0].indexOf(m[1]);
    const slice = buf.subarray(startIdx, startIdx + m[1].length);
    try {
      const inflated = zlib.inflateSync(slice).toString('latin1');
      textChunks.push(inflated);
      // Heuristic tiny font operator (e.g., /F1 1 Tf or /F1 1.5 Tf)
      if (/\/[A-Za-z0-9_]+\s+(?:0?\.\d+|1(?:\.\d+)?|2(?:\.[0-6])?)\s+Tf\b/.test(inflated)) {
        findings.push({
          severity: 'high',
          category: 'pdf_microscopic_font',
          title: 'Microscopic PDF Font Operator (<= 2.6pt) in Content Stream',
          location: fileName,
          snippet: 'Detected tiny font Tf operator (inspect visually at promptguardlocal.waisway.com)',
        });
      }
      // Heuristic white-fill text operator followed by text draw
      if (/(?:1(?:\.0+)?\s+1(?:\.0+)?\s+1(?:\.0+)?\s+rg|1(?:\.0+)?\s+g)[\s\S]{0,120}(?:Tj|TJ)\b/.test(inflated)) {
        findings.push({
          severity: 'high',
          category: 'pdf_white_text_heuristic',
          title: 'White-Text Fill Operator in PDF Content Stream',
          location: fileName,
          snippet: 'Detected white fill (1 1 1 rg / 1 g) before Tj/TJ text draw',
        });
      }
    } catch {
      // non-Flate or image stream
    }
  }

  const combined = textChunks.join('\n');
  const uni = scanUnicodeAndMarkup(combined, fileName);
  findings.push(...uni.findings);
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
  for (const f of findings) {
    if (f.severity === 'critical') score += 45;
    else if (f.severity === 'high') score += 25;
    else score += 10;
  }
  const riskScore = Math.min(100, score);
  const verdict = riskScore >= 60 ? 'poisoned' : riskScore >= 20 ? 'suspicious' : 'clean';
  return { riskScore, verdict };
}

export function scanFile(filePath, options = {}) {
  const customRules = options.customRules || [];
  const buf = fs.readFileSync(filePath);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const ext = path.extname(filePath).toLowerCase();
  const displayPath = options.baseDir ? path.relative(options.baseDir, filePath) || path.basename(filePath) : filePath;

  let rawFindings = [];
  if (ext === '.docx') {
    rawFindings = scanDocxBytes(buf, displayPath, customRules);
  } else if (ext === '.pdf') {
    rawFindings = scanPdfBytesHeuristic(buf, displayPath, customRules);
  } else {
    const text = buf.toString('utf8');
    const uni = scanUnicodeAndMarkup(text, displayPath);
    rawFindings = [
      ...uni.findings,
      ...scanObfuscatedPayloads(text, displayPath),
      ...scanPromptPatterns(text, displayPath, customRules),
    ];
  }

  const findings = dedupeFindings(rawFindings);
  const { riskScore, verdict } = computeVerdict(findings);
  return {
    file: displayPath,
    sha256,
    riskScore,
    verdict,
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
  const walk = (p) => {
    const st = fs.statSync(p);
    if (st.isFile()) {
      files.push(p);
      return;
    }
    if (!st.isDirectory()) return;
    for (const entry of fs.readdirSync(p, { withFileTypes: true })) {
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
