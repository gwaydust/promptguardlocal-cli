# Changelog

All notable changes to `promptguardlocal` (CLI & Offline MCP Server) are documented here.

## [1.2.1] - 2027-01-02

### Fixed
- **PDF Binary Font Stream False Positives (`zero_width_bidi`):** Skipped binary PDF resource streams (`/Length1`, `/Length2`, `/Length3`, `/FontFile2`, `/Subtype /Image|Type1C|CIDFontType0C|OpenType`, `/Type /XRef`, and TrueType/OpenType/TTC font headers) and stripped raw non-ASCII stream bytes from `latin1` zero-width heuristics so raw `0xAD` font bytes in Google Docs/Chromium/Skia PDFs are never flagged as `U+00AD` (`zero_width_bidi`), while `extractPdfDetails()` continues to extract and scan real PDF text strings.

### Added
- **Regression Fixtures:** Added Hari Haran `test-strings.json` (10 SHA-256 verified Unicode/flag/ZWNJ/ZWJ cases) and 8 `gd-*.pdf` fixtures plus binary-font `0xAD` vs real `U+00AD` smuggling regression tests.

## [1.2.0] - 2026-12-31

### Added
- **GlassWorm / Source Repository Scanning:** Directory scans (`promptguardlocal scan <dir>`, `promptguardlocal <dir>`, and MCP `scan_directory`) now include `.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.jsx`, `.py`, and `.sh` files (while skipping `node_modules`, `.git`, `dist`, `build`, `.next`, `.wrangler`, `.venv`, `venv`, `__pycache__`, `coverage`, `.turbo`) with zero-FP source-mode Unicode/GlassWorm/Trojan-Source/Base64/Hex/prompt-injection scanning.
- **GlassWorm Variation Selector Smuggling Detection & Decoding:** Detects both contiguous and interleaved/space-separated Variation Selectors (`U+E0100–U+E01EF` / `U+FE00–U+FE0F`) and decodes Glassworm & direct-byte payloads before running injection rules.
- **Default-Ignorable & Invisible Filler Hardening:** Detects and normalizes `U+2061–U+2064` (Invisible Math), `U+17B4–U+17B5` (Khmer Inherent Vowels), `U+115F–U+1160`/`U+3164`/`U+FFA0` (Hangul Fillers), `U+2800` (Braille Blank), interleaved 1–2 char Unicode Tag runs (`U+E0000–U+E007F`), and zero-width-split Base64/Hex payloads.
- **Lookalike, HTML/Markdown, PDF & DOCX Hardening:**
  - Expanded confusable homoglyph folding (`U+0131`, `U+0261`, `U+04CF`, Greek `κ`/`τ`/`υ`/`η`/`ω`, Armenian `օ`/`հ`/`ո`/`ս`, Latin Small Caps, Enclosed Alphanumeric Supplement `U+1F130–U+1F189`, and NFD `\p{Mn}` combining-mark pass).
  - Bounded HTML/XML numeric & named entity decoding (`&#105;`, `&#x69;`, `&ZeroWidthSpace;`, `&shy;`), HTML5 `--!>` and substantive unclosed EOF comments, `<style>` hidden classes, `<tag hidden>`, `<template>`, `[//]: # (...)` Markdown comments, peer-review & role-hijack rules, and reference-style Markdown image exfiltration.
  - Pure-JS PDF decoding of UTF-16BE `/ActualText`, `/Alt`, `/Outlines` `/Title`, `/Contents` annotations, `/V` AcroForm fields, `/Info` metadata, plus hidden-operator checks (`3 Tr`, CMYK white `0 0 0 0 k`, ExtGState `/ca 0`, OCG `/OFF`, CTM/`Tm` scaling, and `CropBox` clipping).
  - DOCX coverage for `word/footnotes.xml`, `word/endnotes.xml`, `word/styles.xml` inherited hidden styles, nesting-depth-aware `<w:txbxContent>` text boxes, `customXml/*.xml`, `docProps/custom.xml`, `docProps/app.xml`, `word/_rels/*.rels`, `w:tooltip`, near-white luminance (`>= 242`), and numeric XML entities.
- **CI & Supply-Chain Hardening:** Added GitHub Actions CodeQL (`codeql.yml`), Dependabot (`dependabot.yml`), and SHA-pinned workflow dependencies in `ci.yml`.

### Fixed
- **Zero-FP Internationalization & Emoji Preservation:** Preserved UTS #51 RGI UK subdivision flags (`🏴󠁧󠁢󠁥󠁮󠁧󠁿`, `🏴󠁧󠁢󠁳󠁣󠁴󠁿`, `🏴󠁧󠁢󠁷󠁬󠁳󠁿`), Malayalam/Sinhala word-final chillu ZWJ (`U+0D4D`/`U+0DCA` + `U+200D`), balanced Arabic/Hebrew UAX #9 BiDi Isolates (`U+2066–U+2069`), RTL-context `U+061C`/`U+200E`/`U+200F`, CJK Ideographic Variation Sequences, and emoji keycaps/ZWJ sequences.
- Prevented responsive CSS classes such as `class="sm:inline hidden"` from false-positiving as HTML boolean `hidden` attributes.

## [1.1.2] - 2026-12-30
- Added deterministic `preflight` gate (`allow` / `warn` / `block`), `SECURITY.md`, OpenSSF Scorecard workflow, and multilingual PDF/DOCX test coverage.
