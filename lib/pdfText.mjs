// Bounded zero-dependency pure-JS PDF text & hidden-structure extractor for the CLI scanner.
// Handles uncompressed and FlateDecode content streams, literal `(...)` strings with
// PDF escapes, hex `<...>` strings, UTF-16BE strings (with BOM or under a Type0 font),
// ToUnicode CMap `bfchar`/`bfrange` mappings, adjacent Tj/TJ text runs, marked-content
// `/ActualText` & `/Alt`, dictionary metadata/annotations/outlines (`/Contents`, `/V`,
// `/Title`, `/Subject`, `/Keywords`, `/Author`), and hidden PDF operators (`3 Tr`,
// CMYK white `0 0 0 0 k`, ExtGState `/ca 0`, OCG `/OFF`, CTM/Tm font scaling, CropBox).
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

/**
 * Extracts decoded string values for PDF dictionary keys such as
 * /ActualText, /Alt, /Contents, /V, /Title, /Subject, /Keywords, /Author, /TU.
 * Supports both literal `(...)` strings and UTF-16BE / hex `<...>` strings.
 */
function extractDictStringEntries(source, keysRe) {
  const out = [];
  keysRe.lastIndex = 0;
  let m;
  while ((m = keysRe.exec(source)) !== null) {
    const key = m[1];
    const valStart = keysRe.lastIndex;
    const ch = source[valStart];
    if (ch === '(') {
      const { bytes, next } = readLiteralString(source, valStart);
      const decoded = decodePdfStringBytes(bytes, null).trim();
      if (decoded) out.push({ key, text: decoded });
      keysRe.lastIndex = next;
    } else if (ch === '<' && source[valStart + 1] !== '<') {
      const end = source.indexOf('>', valStart + 1);
      if (end === -1) break;
      const decoded = decodePdfStringBytes(hexToBytes(source.slice(valStart + 1, end)), null).trim();
      if (decoded) out.push({ key, text: decoded });
      keysRe.lastIndex = end + 1;
    }
  }
  return out;
}

function parsePdfBox(latin, key) {
  const re = new RegExp(
    `\\/${key}\\s*\\[\\s*([+-]?\\d+(?:\\.\\d+)?)\\s+([+-]?\\d+(?:\\.\\d+)?)\\s+([+-]?\\d+(?:\\.\\d+)?)\\s+([+-]?\\d+(?:\\.\\d+)?)\\s*\\]`
  );
  const m = re.exec(latin);
  if (!m) return null;
  const x0 = Number(m[1]);
  const y0 = Number(m[2]);
  const x1 = Number(m[3]);
  const y1 = Number(m[4]);
  if (![x0, y0, x1, y1].every(Number.isFinite)) return null;
  return {
    x0: Math.min(x0, x1),
    y0: Math.min(y0, y1),
    x1: Math.max(x0, x1),
    y1: Math.max(y0, y1),
  };
}

function extractTextFromContentStream(streamText, fonts, meta = null) {
  const tokens = tokenizeContent(streamText);
  let out = '';
  let operands = [];
  let arrayItems = null;
  let currentFont = '';
  let currentFontSize = 12;
  let lastTmY = null;
  let ctmScale = 1;
  const ctmStack = [];
  let tmScale = 1;
  let textRenderMode = 0;
  let isCmykWhite = false;
  let isTransparentGs = false;
  let inOffOcg = false;
  let ocgDepth = 0;
  let tx = 0;
  let ty = 0;
  let inText = false;

  const appendNewline = () => {
    if (out.length > 0 && !out.endsWith('\n')) out += '\n';
  };
  const recordTextShow = (decoded) => {
    if (!decoded || !decoded.trim()) return;
    if (!meta) return;
    if (textRenderMode === 3) meta.invisibleRenderHits.push(decoded.trim());
    if (isCmykWhite) meta.cmykWhiteHits.push(decoded.trim());
    if (isTransparentGs) meta.transparentGsHits.push(decoded.trim());
    if (inOffOcg) meta.offOcgHits.push(decoded.trim());
    const effectiveFontSize = currentFontSize * ctmScale * tmScale;
    if (effectiveFontSize > 0 && effectiveFontSize <= 2.6 && currentFontSize > 2.6) {
      meta.scaledMicroHits.push({ effectiveFontSize, text: decoded.trim() });
    }
    if (meta.cropBox && inText) {
      const cb = meta.cropBox;
      if (tx < cb.x0 - 2 || tx > cb.x1 + 2 || ty < cb.y0 - 2 || ty > cb.y1 + 2) {
        meta.cropBoxClippedHits.push(decoded.trim());
      }
    }
  };
  const appendText = (bytes) => {
    if (!bytes || bytes.length === 0) return;
    const decoded = decodePdfStringBytes(bytes, fonts.get(currentFont));
    out += decoded;
    recordTextShow(decoded);
  };
  const lastBytes = () => {
    for (let i = operands.length - 1; i >= 0; i -= 1) {
      if (operands[i].type === 'str') return operands[i].bytes;
    }
    return null;
  };
  const numOperands = () => operands.filter((o) => o.type === 'num').map((o) => o.value);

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
    if (op === 'q') {
      ctmStack.push({ ctmScale, isCmykWhite, isTransparentGs });
    } else if (op === 'Q') {
      const prev = ctmStack.pop();
      if (prev) {
        ctmScale = prev.ctmScale;
        isCmykWhite = prev.isCmykWhite;
        isTransparentGs = prev.isTransparentGs;
      }
    } else if (op === 'cm') {
      const ns = numOperands();
      if (ns.length >= 6) {
        const s = Math.hypot(ns[ns.length - 6], ns[ns.length - 5]);
        if (s > 0) ctmScale *= s;
      }
    } else if (op === 'Do') {
      if (meta && ctmScale > 0 && ctmScale < 0.25) {
        const xobjName = [...operands].reverse().find((o) => o.type === 'name')?.value;
        if (xobjName) meta.scaledXObjects.set(xobjName, ctmScale);
      }
    } else if (op === 'gs') {
      const gsName = [...operands].reverse().find((o) => o.type === 'name')?.value;
      if (meta && gsName) {
        isTransparentGs = meta.transparentGsNames.has(gsName);
      }
    } else if (op === 'k') {
      const ns = numOperands();
      if (ns.length >= 4) {
        const [c, mVal, yVal, kVal] = ns.slice(-4);
        isCmykWhite = c <= 0.02 && mVal <= 0.02 && yVal <= 0.02 && kVal <= 0.02;
      }
    } else if (op === 'rg' || op === 'g') {
      isCmykWhite = false;
    } else if (op === 'Tr') {
      const ns = numOperands();
      if (ns.length >= 1) textRenderMode = ns[ns.length - 1];
    } else if (op === 'BDC') {
      const names = operands.filter((o) => o.type === 'name').map((o) => o.value);
      if (meta && names[0] === 'OC' && names[1] && meta.offOcgNames.has(names[1])) {
        inOffOcg = true;
        ocgDepth = 1;
      } else if (inOffOcg) {
        ocgDepth += 1;
      }
    } else if (op === 'BMC') {
      if (inOffOcg) ocgDepth += 1;
    } else if (op === 'EMC') {
      if (inOffOcg) {
        ocgDepth -= 1;
        if (ocgDepth <= 0) {
          inOffOcg = false;
          ocgDepth = 0;
        }
      }
    } else if (op === 'BT') {
      appendNewline();
      inText = true;
      tx = 0;
      ty = 0;
      tmScale = 1;
      lastTmY = null;
    } else if (op === 'ET') {
      appendNewline();
      inText = false;
      textRenderMode = 0;
    } else if (op === 'Tf') {
      const ns = numOperands();
      if (ns.length >= 1) currentFontSize = Math.abs(ns[ns.length - 1]) || 12;
      for (let i = operands.length - 1; i >= 0; i -= 1) {
        if (operands[i].type === 'name') {
          currentFont = operands[i].value;
          break;
        }
      }
    } else if (op === 'Td' || op === 'TD') {
      const ns = numOperands();
      if (ns.length >= 2) {
        tx += ns[ns.length - 2];
        ty += ns[ns.length - 1];
        if (ns[ns.length - 1] !== 0) appendNewline();
      }
    } else if (op === 'T*') {
      appendNewline();
    } else if (op === 'Tm') {
      const ns = numOperands();
      if (ns.length >= 6) {
        const a = ns[ns.length - 6];
        const b = ns[ns.length - 5];
        const x = ns[ns.length - 2];
        const y = ns[ns.length - 1];
        tmScale = Math.hypot(a, b) || 1;
        tx = x;
        ty = y;
        if (lastTmY !== null && y !== lastTmY) appendNewline();
        lastTmY = y;
      }
    } else if (op === 'Tj') {
      appendText(lastBytes());
    } else if (op === 'TJ') {
      for (let i = operands.length - 1; i >= 0; i -= 1) {
        if (operands[i].type === 'array') {
          let buf = '';
          for (const item of operands[i].items) {
            if (item.type === 'str') {
              const dec = decodePdfStringBytes(item.bytes, fonts.get(currentFont));
              out += dec;
              buf += dec;
            }
          }
          if (buf) recordTextShow(buf);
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

  // Also extract /ActualText and /Alt marked-content strings inside content streams
  const markedEntries = extractDictStringEntries(streamText, /\/(ActualText|Alt)\s*(?=[(<])/g);
  for (const me of markedEntries) {
    appendNewline();
    out += me.text;
    if (meta) meta.markedContentHits.push(me);
  }

  return out;
}

function collectHiddenResourceMaps(objects, latin) {
  const offObjNums = new Set();
  const offRe = /\/OFF\s*\[([^\]]*)\]/g;
  let m;
  while ((m = offRe.exec(latin)) !== null) {
    for (const rm of m[1].matchAll(/(\d+)\s+0\s+R/g)) offObjNums.add(rm[1]);
  }
  const offOcgNames = new Set();
  if (offObjNums.size > 0) {
    const propsRe = /\/Properties\s*<<([\s\S]*?)>>/g;
    while ((m = propsRe.exec(latin)) !== null) {
      for (const pm of m[1].matchAll(/\/([A-Za-z0-9_.-]+)\s+(\d+)\s+0\s+R/g)) {
        if (offObjNums.has(pm[2])) offOcgNames.add(pm[1]);
      }
    }
  }

  const transparentGsObjNums = new Set();
  for (const [objNum, obj] of objects.entries()) {
    if (/\/(?:ca|CA)\s+0(?:\.0+)?(?:\s|\/|>>|$)/.test(obj.dict)) {
      transparentGsObjNums.add(String(objNum));
    }
  }
  const transparentGsNames = new Set();
  if (transparentGsObjNums.size > 0) {
    const gsRe = /\/ExtGState\s*<<([\s\S]*?)>>/g;
    while ((m = gsRe.exec(latin)) !== null) {
      for (const gm of m[1].matchAll(/\/([A-Za-z0-9_.-]+)\s+(\d+)\s+0\s+R/g)) {
        if (transparentGsObjNums.has(gm[2])) transparentGsNames.add(gm[1]);
      }
    }
  }

  const xobjObjMap = new Map();
  const xobjRe = /\/XObject\s*<<([\s\S]*?)>>/g;
  while ((m = xobjRe.exec(latin)) !== null) {
    for (const xm of m[1].matchAll(/\/([A-Za-z0-9_.-]+)\s+(\d+)\s+0\s+R/g)) {
      xobjObjMap.set(xm[1], Number(xm[2]));
    }
  }

  const mediaBox = parsePdfBox(latin, 'MediaBox');
  const rawCropBox = parsePdfBox(latin, 'CropBox');
  const cropBox =
    rawCropBox &&
    mediaBox &&
    (rawCropBox.x0 > mediaBox.x0 + 1 ||
      rawCropBox.y0 > mediaBox.y0 + 1 ||
      rawCropBox.x1 < mediaBox.x1 - 1 ||
      rawCropBox.y1 < mediaBox.y1 - 1)
      ? rawCropBox
      : null;

  return { offOcgNames, transparentGsNames, xobjObjMap, cropBox };
}

/**
 * Full bounded pure-JS PDF text + metadata + hidden-operator inspector.
 */
export function extractPdfDetails(buf, latin, options = {}) {
  const caps = {
    maxStreams: options.maxStreams ?? DEFAULT_MAX_STREAMS,
    maxInflateEntryBytes: options.maxInflateEntryBytes ?? DEFAULT_MAX_INFLATE_ENTRY_BYTES,
    maxTotalInflatedBytes: options.maxTotalInflatedBytes ?? DEFAULT_MAX_TOTAL_INFLATED_BYTES,
  };
  const latinText = latin ?? buf.toString('latin1');
  const objects = parsePdfObjects(latinText, caps);
  const { offOcgNames, transparentGsNames, xobjObjMap, cropBox } = collectHiddenResourceMaps(
    objects,
    latinText
  );

  const meta = {
    offOcgNames,
    transparentGsNames,
    cropBox,
    scaledXObjects: new Map(),
    invisibleRenderHits: [],
    cmykWhiteHits: [],
    transparentGsHits: [],
    offOcgHits: [],
    scaledMicroHits: [],
    cropBoxClippedHits: [],
    markedContentHits: [],
    dictStrings: [],
  };

  if (objects.size === 0) {
    return { text: '', meta };
  }
  const fonts = collectPdfFonts(objects);

  // Extract decoded strings from PDF dictionaries: /Contents (annots), /V (AcroForm),
  // /Title (outlines/info), /Subject, /Keywords, /Author, /TU, /ActualText, /Alt
  const dictKeysRe =
    /\/(ActualText|Alt|Contents|V|Title|Subject|Keywords|Author|TU)\s*(?=[(<])/g;
  for (const obj of objects.values()) {
    const entries = extractDictStringEntries(obj.dict, dictKeysRe);
    for (const e of entries) meta.dictStrings.push(e);
  }

  const pages = [];
  for (const obj of objects.values()) {
    const text = obj.stream?.text;
    if (!text) continue;
    if (!/\b(?:BT|Tj|TJ)\b/.test(text) && !/\/(?:ActualText|Alt)\b/.test(text)) continue;
    const isFormXObject = /\/Subtype\s*\/Form\b/.test(obj.dict);
    const extracted = extractTextFromContentStream(
      text,
      fonts,
      isFormXObject ? { ...meta, cropBox: null } : meta
    );
    if (extracted) pages.push(extracted);
  }

  // Check Form XObjects invoked under tiny CTM scale (< 0.25)
  for (const [xobjName, scale] of meta.scaledXObjects.entries()) {
    const objNum = xobjObjMap.get(xobjName);
    const xobj = objNum !== undefined ? objects.get(objNum) : null;
    const streamText = xobj?.stream?.text;
    if (!streamText) continue;
    const tfMatches = [...streamText.matchAll(/\/[A-Za-z0-9_.-]+\s+([+-]?(?:\d+\.?\d*|\.\d+))\s+Tf\b/g)];
    for (const tm of tfMatches) {
      const sz = Math.abs(Number(tm[1]));
      const eff = sz * scale;
      if (eff > 0 && eff <= 2.6) {
        const extracted = extractTextFromContentStream(streamText, fonts, null).trim();
        if (extracted) {
          meta.scaledMicroHits.push({ effectiveFontSize: eff, text: extracted });
        }
        break;
      }
    }
  }

  return { text: pages.join('\n'), meta };
}

/**
 * Extracts readable Unicode text from all bounded text content streams and
 * marked-content/metadata dictionaries in a PDF.
 */
export function extractPdfText(buf, latin, options = {}) {
  const { text, meta } = extractPdfDetails(buf, latin, options);
  const parts = [];
  if (text) parts.push(text);
  for (const ds of meta.dictStrings) {
    if (ds.text) parts.push(ds.text);
  }
  return parts.join('\n');
}
