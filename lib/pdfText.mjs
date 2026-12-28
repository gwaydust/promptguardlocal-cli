// Bounded zero-dependency pure-JS PDF text extractor for the CLI scanner.
// Handles uncompressed and FlateDecode content streams, literal `(...)` strings with
// PDF escapes, hex `<...>` strings, UTF-16BE strings (with BOM or under a Type0 font),
// ToUnicode CMap `bfchar`/`bfrange` mappings, and adjacent Tj/TJ text runs joined
// before pattern matching. This is intentionally not a full PDF renderer / CID font
// engine: encrypted PDFs, exotic CMaps, and glyph-only fonts without ToUnicode remain
// out of scope (use pdftotext/qpdf/mutool or the browser app for those).
import zlib from 'node:zlib';

const DEFAULT_MAX_STREAMS = 2000;
const DEFAULT_MAX_INFLATE_ENTRY_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_INFLATED_BYTES = 32 * 1024 * 1024;

function decodeUtf16BeBytes(bytes) {
  let out = '';
  for (let i = 0; i + 1 < bytes.length; i += 2) {
    out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
  }
  return out;
}

function decodeUtf16BeHex(hex) {
  let out = '';
  for (let i = 0; i + 3 < hex.length; i += 4) {
    out += String.fromCharCode(parseInt(hex.slice(i, i + 4), 16));
  }
  if (hex.length % 4 === 2) {
    out += String.fromCharCode(parseInt(hex.slice(-2), 16));
  }
  if (out.charCodeAt(0) === 0xfeff) out = out.slice(1);
  return out;
}

function hexToBytes(hex) {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  const len = Math.floor(clean.length / 2);
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i += 1) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  if (clean.length % 2 === 1) {
    const padded = new Uint8Array(len + 1);
    padded.set(bytes);
    padded[len] = parseInt(clean.slice(-1) + '0', 16);
    return padded;
  }
  return bytes;
}

function incrementUtf16Hex(hex) {
  const units = [];
  for (let i = 0; i + 3 < hex.length; i += 4) units.push(parseInt(hex.slice(i, i + 4), 16));
  if (units.length === 0) return hex;
  let carry = 1;
  for (let i = units.length - 1; i >= 0 && carry; i -= 1) {
    units[i] = (units[i] + 1) & 0xffff;
    carry = units[i] === 0 ? 1 : 0;
  }
  return units.map((u) => u.toString(16).padStart(4, '0').toUpperCase()).join('');
}

function parseCMap(cmapText) {
  const map = new Map();
  let codeBytes = 2;

  const codeSpace = cmapText.match(/begincodespacerange([\s\S]*?)endcodespacerange/);
  if (codeSpace) {
    const firstHex = codeSpace[1].match(/<([0-9a-fA-F]+)>/);
    if (firstHex) codeBytes = Math.max(1, Math.min(4, Math.ceil(firstHex[1].length / 2)));
  }

  const bfcharRe = /beginbfchar([\s\S]*?)endbfchar/g;
  let m;
  while ((m = bfcharRe.exec(cmapText)) !== null) {
    const pairRe = /<([0-9a-fA-F]+)>\s*<([0-9a-fA-F]+)>/g;
    let p;
    while ((p = pairRe.exec(m[1])) !== null) {
      map.set(parseInt(p[1], 16), decodeUtf16BeHex(p[2]));
    }
  }

  const bfrangeRe = /beginbfrange([\s\S]*?)endbfrange/g;
  while ((m = bfrangeRe.exec(cmapText)) !== null) {
    const lineRe =
      /<([0-9a-fA-F]+)>\s*<([0-9a-fA-F]+)>\s*(?:<([0-9a-fA-F]+)>|\[([^\]]*)\])/g;
    let r;
    while ((r = lineRe.exec(m[1])) !== null) {
      const start = parseInt(r[1], 16);
      const end = parseInt(r[2], 16);
      if (end < start || end - start > 65535) continue;
      if (r[3]) {
        let destHex = r[3];
        for (let code = start; code <= end; code += 1) {
          map.set(code, decodeUtf16BeHex(destHex));
          destHex = incrementUtf16Hex(destHex);
        }
      } else if (r[4]) {
        const dests = [...r[4].matchAll(/<([0-9a-fA-F]+)>/g)].map((d) => decodeUtf16BeHex(d[1]));
        for (let i = 0; i < dests.length && start + i <= end; i += 1) {
          map.set(start + i, dests[i]);
        }
      }
    }
  }

  return { map, codeBytes };
}

function extractStreamFromObject(body, dictText, maxOutputLength) {
  const streamIdx = body.indexOf('stream');
  if (streamIdx === -1) return null;
  // The token must be `stream` followed by EOL, not the tail of `endstream`.
  const before = streamIdx >= 5 ? body.slice(streamIdx - 5, streamIdx) : '';
  if (before.endsWith('end')) return null;

  let dataStart = streamIdx + 6;
  if (body[dataStart] === '\r' && body[dataStart + 1] === '\n') dataStart += 2;
  else if (body[dataStart] === '\n') dataStart += 1;
  else return null;

  let dataEnd = -1;
  const lengthMatch = dictText.match(/\/Length\s+(\d+)(?!\s+\d+\s+R)/);
  if (lengthMatch) {
    const declared = Number(lengthMatch[1]);
    if (declared >= 0 && dataStart + declared <= body.length) dataEnd = dataStart + declared;
  }
  if (dataEnd === -1) {
    const endIdx = body.indexOf('endstream', dataStart);
    if (endIdx === -1) return null;
    dataEnd = endIdx;
    if (dataEnd > dataStart && body[dataEnd - 1] === '\n') dataEnd -= 1;
    if (dataEnd > dataStart && body[dataEnd - 1] === '\r') dataEnd -= 1;
  }

  const raw = Buffer.from(body.slice(dataStart, dataEnd), 'latin1');
  if (raw.length === 0) return { bytes: raw, text: '' };

  const isFlate = /\/FlateDecode\b/.test(dictText);
  try {
    const inflated = zlib.inflateSync(raw, { maxOutputLength });
    return { bytes: inflated, text: inflated.toString('latin1') };
  } catch {
    if (isFlate || /\/Filter\b/.test(dictText)) return null;
    return { bytes: raw, text: raw.toString('latin1') };
  }
}

function parsePdfObjects(latin, caps) {
  const objects = new Map();
  let totalInflated = 0;
  const objRe = /(\d+)\s+(\d+)\s+obj\b/g;
  let m;
  while ((m = objRe.exec(latin)) !== null) {
    const objNum = Number(m[1]);
    if (objects.has(objNum)) continue;
    const start = objRe.lastIndex;
    const endobjIdx = latin.indexOf('endobj', start);
    const objEnd = endobjIdx === -1 ? latin.length : endobjIdx;
    const body = latin.slice(start, objEnd);
    const dictEnd = body.indexOf('stream');
    const dictText = dictEnd === -1 ? body : body.slice(0, dictEnd);
    let stream = null;
    if (dictEnd !== -1 && totalInflated < caps.maxTotalInflatedBytes) {
      const remaining = caps.maxTotalInflatedBytes - totalInflated;
      const cap = Math.min(caps.maxInflateEntryBytes, remaining);
      stream = extractStreamFromObject(body, dictText, cap);
      if (stream) totalInflated += stream.bytes.length;
    }
    objects.set(objNum, { dict: dictText, stream });
    if (objects.size >= caps.maxStreams) break;
    // Never let the object regex re-enter this object's (possibly binary) stream body.
    objRe.lastIndex = Math.max(objRe.lastIndex, objEnd + 6);
  }
  return objects;
}

function collectPdfFonts(objects) {
  const fonts = new Map();
  const fontEntries = [];

  for (const obj of objects.values()) {
    const dict = obj.dict;
    let fm;
    const inlineFontDictRe = /\/Font\s*<<([\s\S]*?)>>/g;
    while ((fm = inlineFontDictRe.exec(dict)) !== null) {
      const entryRe = /\/([A-Za-z0-9_.-]+)\s+(\d+)\s+0\s+R/g;
      let em;
      while ((em = entryRe.exec(fm[1])) !== null) {
        fontEntries.push([em[1], Number(em[2])]);
      }
    }
    const fontRefRe = /\/Font\s+(\d+)\s+0\s+R/g;
    while ((fm = fontRefRe.exec(dict)) !== null) {
      const resourceObj = objects.get(Number(fm[1]));
      if (!resourceObj) continue;
      const entryRe = /\/([A-Za-z0-9_.-]+)\s+(\d+)\s+0\s+R/g;
      let em;
      while ((em = entryRe.exec(resourceObj.dict)) !== null) {
        fontEntries.push([em[1], Number(em[2])]);
      }
    }
  }

  for (const [name, objNum] of fontEntries) {
    if (fonts.has(name)) continue;
    const fontObj = objects.get(objNum);
    if (!fontObj) continue;
    const isType0 =
      /\/Subtype\s*\/Type0\b/.test(fontObj.dict) || /\/Identity-[HV]\b/.test(fontObj.dict);
    let cmap = null;
    const toUnicode = fontObj.dict.match(/\/ToUnicode\s+(\d+)\s+0\s+R/);
    if (toUnicode) {
      const cmapObj = objects.get(Number(toUnicode[1]));
      if (cmapObj?.stream?.text) cmap = parseCMap(cmapObj.stream.text);
    }
    fonts.set(name, { isType0, cmap });
  }

  return fonts;
}

function looksLikeUtf16Be(bytes) {
  if (bytes.length < 4 || bytes.length % 2 !== 0) return false;
  let zeroHigh = 0;
  for (let i = 0; i < bytes.length; i += 2) {
    if (bytes[i] === 0 && bytes[i + 1] !== 0) zeroHigh += 1;
  }
  return zeroHigh >= 2 && zeroHigh >= bytes.length / 4;
}

function decodePdfStringBytes(bytes, fontInfo) {
  if (bytes.length === 0) return '';
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    return decodeUtf16BeBytes(bytes.subarray(2));
  }
  if (fontInfo?.cmap) {
    const { map, codeBytes } = fontInfo.cmap;
    let out = '';
    for (let i = 0; i + codeBytes <= bytes.length; i += codeBytes) {
      let code = 0;
      for (let k = 0; k < codeBytes; k += 1) code = (code << 8) | bytes[i + k];
      const mapped = map.get(code);
      if (mapped !== undefined) out += mapped;
      else if (codeBytes === 2 && code >= 0x20) out += String.fromCharCode(code);
      else if (codeBytes === 1 && code >= 0x20 && code <= 0x7e) out += String.fromCharCode(code);
    }
    return out;
  }
  if (fontInfo?.isType0 && bytes.length % 2 === 0) {
    return decodeUtf16BeBytes(bytes);
  }
  if (looksLikeUtf16Be(bytes)) {
    return decodeUtf16BeBytes(bytes);
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return Buffer.from(bytes).toString('latin1');
  }
}

function readLiteralString(src, start) {
  const bytes = [];
  let i = start + 1;
  let depth = 1;
  while (i < src.length && depth > 0) {
    const ch = src[i];
    if (ch === '\\') {
      const next = src[i + 1];
      if (next === undefined) {
        i += 1;
        break;
      }
      if (next === 'n') {
        bytes.push(0x0a);
        i += 2;
      } else if (next === 'r') {
        bytes.push(0x0d);
        i += 2;
      } else if (next === 't') {
        bytes.push(0x09);
        i += 2;
      } else if (next === 'b') {
        bytes.push(0x08);
        i += 2;
      } else if (next === 'f') {
        bytes.push(0x0c);
        i += 2;
      } else if (next === '\r') {
        i += src[i + 2] === '\n' ? 3 : 2;
      } else if (next === '\n') {
        i += 2;
      } else if (next >= '0' && next <= '7') {
        let octal = '';
        let k = i + 1;
        while (k < src.length && octal.length < 3 && src[k] >= '0' && src[k] <= '7') {
          octal += src[k];
          k += 1;
        }
        bytes.push(parseInt(octal, 8) & 0xff);
        i = k;
      } else {
        bytes.push(next.charCodeAt(0) & 0xff);
        i += 2;
      }
    } else if (ch === '(') {
      depth += 1;
      bytes.push(0x28);
      i += 1;
    } else if (ch === ')') {
      depth -= 1;
      if (depth > 0) bytes.push(0x29);
      i += 1;
    } else {
      bytes.push(ch.charCodeAt(0) & 0xff);
      i += 1;
    }
  }
  return { bytes: Uint8Array.from(bytes), next: i };
}

const NUMBER_RE = /^[+-]?(?:\d+\.?\d*|\.\d+)$/;

function tokenizeContent(src) {
  const tokens = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    if (ch === '%') {
      while (i < n && src[i] !== '\n' && src[i] !== '\r') i += 1;
      continue;
    }
    if (ch === ' ' || ch === '\n' || ch === '\r' || ch === '\t' || ch === '\f' || ch === '\0') {
      i += 1;
      continue;
    }
    if (ch === '(') {
      const { bytes, next } = readLiteralString(src, i);
      tokens.push({ type: 'str', bytes });
      i = next;
      continue;
    }
    if (ch === '<') {
      if (src[i + 1] === '<') {
        i += 2;
        continue;
      }
      const end = src.indexOf('>', i + 1);
      if (end === -1) break;
      tokens.push({ type: 'str', bytes: hexToBytes(src.slice(i + 1, end)) });
      i = end + 1;
      continue;
    }
    if (ch === '>') {
      i += src[i + 1] === '>' ? 2 : 1;
      continue;
    }
    if (ch === '[') {
      tokens.push({ type: 'arraystart' });
      i += 1;
      continue;
    }
    if (ch === ']') {
      tokens.push({ type: 'arrayend' });
      i += 1;
      continue;
    }
    if (ch === '/') {
      let j = i + 1;
      while (j < n && !/[\s[\]()<>{}%\/]/.test(src[j])) j += 1;
      tokens.push({ type: 'name', value: src.slice(i + 1, j) });
      i = j;
      continue;
    }
    let j = i;
    while (j < n && !/[\s[\]()<>{}%\/]/.test(src[j])) j += 1;
    if (j === i) {
      i += 1;
      continue;
    }
    const word = src.slice(i, j);
    i = j;
    if (NUMBER_RE.test(word)) tokens.push({ type: 'num', value: Number(word) });
    else tokens.push({ type: 'word', value: word });
  }
  return tokens;
}

function extractTextFromContentStream(streamText, fonts) {
  const tokens = tokenizeContent(streamText);
  let out = '';
  let operands = [];
  let arrayItems = null;
  let currentFont = '';
  let lastTmY = null;

  const appendNewline = () => {
    if (out.length > 0 && !out.endsWith('\n')) out += '\n';
  };
  const appendText = (bytes) => {
    if (!bytes || bytes.length === 0) return;
    out += decodePdfStringBytes(bytes, fonts.get(currentFont));
  };
  const lastBytes = () => {
    for (let i = operands.length - 1; i >= 0; i -= 1) {
      if (operands[i].type === 'str') return operands[i].bytes;
    }
    return null;
  };

  for (const tok of tokens) {
    if (tok.type === 'arraystart') {
      arrayItems = [];
      continue;
    }
    if (tok.type === 'arrayend') {
      operands.push({ type: 'array', items: arrayItems || [] });
      arrayItems = null;
      continue;
    }
    if (arrayItems !== null) {
      if (tok.type === 'str' || tok.type === 'num') arrayItems.push(tok);
      continue;
    }
    if (tok.type === 'str' || tok.type === 'name' || tok.type === 'num') {
      operands.push(tok);
      continue;
    }
    if (tok.type !== 'word') continue;

    const op = tok.value;
    if (op === 'BT') {
      appendNewline();
      lastTmY = null;
    } else if (op === 'ET') {
      appendNewline();
    } else if (op === 'Tf') {
      for (let i = operands.length - 1; i >= 0; i -= 1) {
        if (operands[i].type === 'name') {
          currentFont = operands[i].value;
          break;
        }
      }
    } else if (op === 'Td' || op === 'TD') {
      const ty = operands.length >= 2 ? operands[operands.length - 1].value : 0;
      if (typeof ty === 'number' && ty !== 0) appendNewline();
    } else if (op === 'T*') {
      appendNewline();
    } else if (op === 'Tm') {
      const y = operands.length >= 6 ? operands[operands.length - 1].value : null;
      if (typeof y === 'number') {
        if (lastTmY !== null && y !== lastTmY) appendNewline();
        lastTmY = y;
      }
    } else if (op === 'Tj') {
      appendText(lastBytes());
    } else if (op === 'TJ') {
      for (let i = operands.length - 1; i >= 0; i -= 1) {
        if (operands[i].type === 'array') {
          for (const item of operands[i].items) {
            if (item.type === 'str') appendText(item.bytes);
          }
          break;
        }
      }
    } else if (op === "'") {
      appendNewline();
      appendText(lastBytes());
    } else if (op === '"') {
      appendNewline();
      appendText(lastBytes());
    }
    operands = [];
  }
  return out;
}

/**
 * Extracts readable Unicode text from all bounded text content streams in a PDF.
 * Adjacent Tj/TJ show-text operators are concatenated without inserted separators so
 * directives split across runs are reassembled before regex matching.
 */
export function extractPdfText(buf, latin, options = {}) {
  const caps = {
    maxStreams: options.maxStreams ?? DEFAULT_MAX_STREAMS,
    maxInflateEntryBytes: options.maxInflateEntryBytes ?? DEFAULT_MAX_INFLATE_ENTRY_BYTES,
    maxTotalInflatedBytes: options.maxTotalInflatedBytes ?? DEFAULT_MAX_TOTAL_INFLATED_BYTES,
  };
  const latinText = latin ?? buf.toString('latin1');
  const objects = parsePdfObjects(latinText, caps);
  if (objects.size === 0) return '';
  const fonts = collectPdfFonts(objects);

  const pages = [];
  for (const obj of objects.values()) {
    const text = obj.stream?.text;
    if (!text) continue;
    if (!/\b(?:BT|Tj|TJ)\b/.test(text)) continue;
    const extracted = extractTextFromContentStream(text, fonts);
    if (extracted) pages.push(extracted);
  }
  return pages.join('\n');
}
