# QuickSand Version 2.3.5

**QuickSand Python Package and Command-Line Tool**

QuickSand is a fast, self-contained Python analysis framework for analyzing suspected malware documents and PDFs to identify exploits, obfuscated scripts, embedded executables, and high-risk active content across nested streams, encodings, and compressions.

QuickSand uses **native Python standard-library binary parsers** inside a single module (`src/quicksand/quicksand.py`) paired with **YARA** signatures (`yara-python>=4.3.0` is the only external dependency).

A hosted version, developer REST API, and MCP server (`malwaretracker-mcp`) are available at [malwaretracker.com](https://malwaretracker.com/).

---

## Supported Formats & Capabilities

- **OLE2 Compound Files (`[MS-CFB]`)**: Native parsing of `.doc`, `.xls`, `.ppt`, `.msg`, and HWP documents, including FAT/DIFAT/MiniFAT stream extraction, `[MS-OLEPS]` `SummaryInformation` / `DocumentSummaryInformation` metadata extraction, and `[MS-OXRTFCP]` Outlook MAPI Compressed RTF (`LZFu` / `MELA`) decompression.
- **VBA Macros (`[MS-OVBA]`)**: Native decompression of compressed VBA macro streams (`Macros`, `_VBA_PROJECT_CUR`, `VBA`) while also scanning raw streams to catch VBA stomping / p-code tampering.
- **Excel 4.0 (XLM) Macros (`[MS-XLS]`)**: Native BIFF5/BIFF8 scanner for `BOUNDSHEET` macro sheets, `Auto_Open` / `Auto_Close` built-in labels, `FORMULA` tokens (`EXEC`, `CALL`, `REGISTER`, `CHAR`, `GET.WORKSPACE`), `SST`, and `DCONN` data connections.
- **Encrypted Office Documents (`[MS-OFFCRYPTO]`)**: Built-in detection and in-memory decryption of ECMA-376 Standard Encryption (AES-128/192/256 & CryptoAPI RC4) and Agile Encryption (XML v4.4) using user-supplied passwords and common malware passwords (such as `VelvetSweatshop`).
- **Rich Text Format (RTF)**: Native extraction of `\objdata`, `ods`, and `datastore` hex streams, OLE 1.0 objects (e.g., Equation Editor `Equation.3`), trailing `\objdata` presentation streams (`CVE-2025-21298`), and `OLEPackage` embedded files (with resilience against RTF control-word obfuscation).
- **PDF Documents**: Native stream parser and filter pipeline supporting `/FlateDecode` (including PNG row predictors 10–15), `/ASCIIHexDecode`, `/ASCII85Decode`, `/LZWDecode`, `/RunLengthDecode`, `#xx` hex-escaped dictionary/filter names, `/EmbeddedFile` recursive scanning, Widget `/V` Base64 payload decoding (`CVE-2026-34621`), and PDF 1.5+ `/ObjStm` compressed object streams.
- **OpenXML / ZIP / Archive Containers**: Extraction and recursive analysis of `.docx`, `.xlsx`, `.pptx`, embedded archives, password-protected ZIPs (both legacy PKWARE `ZipCrypto` and WinZip `AES-128/192/256` / `WZ_AES` using `-p` and built-in malware passwords like `infected` and `infected1`), ZIP entry filename manifests (`CVE-2023-38831`, `CVE-2025-59689`), WinRAR ADS path traversal (`CVE-2025-8088`), relationships (`oleObject`, `aFChunk`, external templates), and ActiveX controls.
- **CybercentreCanada CaRT (`.cart`)**: Native, zero-dependency unpacking and recursive analysis of neutered malware transport containers (both default RC4 key and custom `-p` / Base64 RC4 keys), including extraction of embedded JSON header/footer metadata and unpacked payload hashes.
- **MIME / MHT / ActiveMime / WordML (`mso`)**: Base64 decoding and zlib inflation of `ActiveMime` headers and embedded payloads.
- **PostScript (`ps`), OneNote (`.one`), Flash (`CWS`/`FWS`), & Windows Shell (`.lnk`, `.library-ms`, `.settingcontent-ms`)**: Hex/zlib payload extraction and embedded script, deserialization, NTLM coercion, and executable detection.
- **Extensible YARA Packs & AI/RAG Prompt-Injection Defense**: Native support for loading custom YARA rule packs across all unpacked streams (`--extra-rules`) and optional AI/RAG prompt-injection scanning (`--ai-safety`) powered by the QuickSand Pro `quicksand_ai_safety.yara` ruleset (invisible PDF `3 Tr` / `/ActualText`, OOXML `<w:vanish/>`, Unicode Plane 14 smuggling, and agent tool-call hijacks).

---

## Parser Hardening & Security

Because all format parsers in `src/quicksand/quicksand.py` are written in memory-safe pure Python with explicit bounds checks, document buffer-overflow exploits (such as Equation Editor stack overflows or RTF `\fonttbl` heap corruption) cannot corrupt memory in QuickSand. In addition, QuickSand enforces strict resource limits against parser Denial-of-Service (DoS) attacks:

- **Decompression & Zip Bomb Protection**: All `zlib`, PDF `/FlateDecode`, `/LZWDecode`, `/RunLengthDecode`, MS-OVBA, and OpenXML ZIP stream reads are capped at **32 MB** (`MAX_DECOMPRESSED_STREAM_SIZE`) with archive entry limits (`MAX_ARCHIVE_ENTRIES = 1024`).
- **Cycle & Depth Guards**: OLE FAT/DIFAT/MiniFAT chains track visited sectors to prevent infinite loops, directory tree walks are depth-bounded, and recursive container analysis is capped at `MAX_NESTING_DEPTH = 10`.
- **Header & Crypto Bounds**: PDF PNG predictor column widths (`<= 65536`), OLE sector shifts (`512` or `4096` bytes), and Agile Encryption KDF `spinCount` (`<= 250,000`) are validated, and `<!DOCTYPE` / `<!ENTITY` declarations are rejected to prevent XML Billion Laughs attacks.

---

## Repository Structure

- `src/quicksand/quicksand.py`: Single-file QuickSand engine, native format parsers, and CLI entry point.
- `src/quicksand/quicksand_exploits.yara`: YARA signatures for Office, RTF, VBA, XLM, OpenXML, and OneNote exploits and warnings.
- `src/quicksand/quicksand_pdf.yara`: YARA signatures for PDF exploits, JavaScript obfuscation, and active content.
- `src/quicksand/quicksand_exe.yara`: YARA signatures for embedded PE/ELF binaries, LNK shortcuts, HTA/SCT scriptlets, and encoded payloads.
- `bin/quicksand`: Command-line wrapper script.
- `quicksand.spec`: PyInstaller specification for building standalone single-file executables (`quicksand.exe`, `quicksand-linux-x86_64`, `quicksand-macos-arm64`).
- `.github/workflows/build-windows-exe.yml`: GitHub Actions workflow for building standalone executables across Windows, Linux, and macOS.
- `.github/workflows/publish-pypi.yml`: GitHub Actions workflow for building and publishing the Python package to PyPI.
- [gcloud/](gcloud/README.md): Optional Google Cloud Run functions.
- [lambda/](lambda/README.md): Optional AWS Lambda functions.

---

## Dependencies

- Python `>= 3.7`
- `yara-python >= 4.3.0`

---

## Installation

### Install from PyPI

```bash
pip3 install quicksand
```

### Upgrade from PyPI

```bash
pip3 install --upgrade quicksand
```

### Install from Source

```bash
git clone https://github.com/tylabs/quicksand.git
cd quicksand
pip3 install .
```

### Building a Standalone Windows Executable (`quicksand.exe`)

When installed via `pip install .` on Windows, `pip` automatically creates a `quicksand.exe` CLI wrapper in your Python `Scripts\` directory.

To build a portable, single-file `dist\quicksand.exe` (which includes Python, `yara-python`, and all `.yara` rule files so no Python installation is required on the target machine):

```powershell
pip install -r requirements.txt pyinstaller
pyinstaller --clean quicksand.spec
```

> **Tip:** The standalone `quicksand.exe` uses its bundled `.yara` rules automatically, or you can place custom `quicksand_exploits.yara`, `quicksand_exe.yara`, or `quicksand_pdf.yara` files in the same folder as `quicksand.exe` to override them without rebuilding.

---

## Command-Line Usage

```text
usage: quicksand [-h] [--version] [-v] [-c] [-y] [-t SECONDS] [-p PASSWORD]
                 [-d DIR] [-f {json,txt}] [-o FILE] [-e FILE] [-x FILE]
                 [-a FILE] [--rules-dir DIR] [--extra-rules FILE]
                 [--ai-safety] [--ai-rules FILE] [--update] [--force-update]
                 [--feed-url URL] [--api-key KEY] [--rules-info]
                 [document]

QuickSand v2.3.5 - Document and PDF malware analysis tool.
Scans nested streams inside Office (OLE2, OpenXML, RTF, VBA, XLM), PDF,
ZIP (including ZipCrypto & WinZip AES passwords), CaRT (.cart), MIME/ActiveMime,
PostScript, and OneNote files using YARA signatures.

positional arguments:
  document              path to a document file or directory of documents to
                        scan

optional arguments:
  -h, --help            show this help message and exit
  --version             show program's version number and exit

analysis & extraction options:
  -v, --verbose         enable verbose diagnostic logging during analysis
  -c, --capture         capture decoded stream contents in results
  -y, --yara            include matched YARA string offsets and previews in
                        output
  -t SECONDS, --timeout SECONDS
                        per-file analysis timeout in seconds (default: 0 =
                        unlimited)
  -p PASSWORD, --password PASSWORD
                        password for decrypting protected Office documents,
                        ZIP archives, and CaRT files
  -d DIR, --dropdir DIR
                        directory to write extracted binary streams to
                        (implies --capture)

output options:
  -f {json,txt}, --format {json,txt}
                        report output format: 'json' or 'txt' (default: json)
  -o FILE, --out FILE   write report output to FILE instead of stdout

custom YARA signature & feed options:
  -e FILE, --exploit FILE
                        custom path to exploit YARA rules (default: resolved
                        quicksand_exploits.yara)
  -x FILE, --exe FILE   custom path to executable YARA rules (default:
                        resolved quicksand_exe.yara)
  -a FILE, --pdf FILE   custom path to PDF YARA rules (default: resolved
                        quicksand_pdf.yara)
  --rules-dir DIR       directory containing quicksand_{exploits,exe,pdf}.yara
                        (overrides QUICKSAND_RULES_DIR)
  --extra-rules FILE    additional YARA rule file to scan across all extracted
                        streams (repeatable; also reads QUICKSAND_EXTRA_RULES)
  --ai-safety, --ai     enable AI/RAG prompt-injection scanning using Pro
                        quicksand_ai_safety.yara (also reads
                        QUICKSAND_ENABLE_AI=1)
  --ai-rules FILE       explicit path to quicksand_ai_safety.yara (implies
                        --ai-safety)
  --update, --update-rules
                        sync latest YARA signatures from the configured
                        signature feed (e.g. api.malwaretracker.com Pro)
  --force-update        force re-downloading signatures during --update even
                        if local digests match
  --feed-url URL        signature feed base URL (default: QUICKSAND_FEED_URL
                        or https://api.malwaretracker.com/v1/rules)
  --api-key KEY         API key for Pro signature feed (default:
                        MALWARETRACKER_API_KEY or QUICKSAND_API_KEY)
  --rules-info          display active YARA rule paths, sources, hashes, and
                        feed metadata as JSON

examples:
  quicksand suspicious.doc
  quicksand -f txt -y invoice.pdf
  quicksand -p VelvetSweatshop encrypted.xls
  quicksand -p infected1 sample.zip
  quicksand sample.doc.cart
  quicksand -d extracted_streams/ -o report.json samples_dir/
  quicksand --update --api-key $MALWARETRACKER_API_KEY
  quicksand --ai-safety suspicious.pdf
  quicksand --extra-rules custom_rules.yara suspicious.doc
  quicksand --rules-info
```

### Scan a Single Document

```bash
quicksand document.doc
```

### Scan a Directory of Documents and Save Text Report

```bash
quicksand -f txt -o report.txt malware_samples/
```

### Extract Decoded Streams to Disk

```bash
quicksand -d extracted_streams/ suspicious.rtf
```

---

## Python Module Usage

### Scan a Document from Memory (`bytes`)

```python
import pprint
from quicksand import quicksand

with open("document.doc", "rb") as f:
    data = f.read()

qs = quicksand(data, timeout=18, strings=True)
qs.process()
pprint.pprint(qs.results)
```

### Scan a Document by File Path

```python
from quicksand import quicksand

qs = quicksand("file.pdf")
qs.process()
print(qs.results["risk"], qs.results["score"], qs.results["rating"])
```

### Scan All Files in a Directory

```python
from quicksand import quicksand

results = quicksand.readDir("malware_samples/")
```

Returns a dictionary mapping `{filepath: qs.results, ...}`.

### Optional `quicksand(...)` Parameters

- `capture` (`bool`, default `False`): Store decoded stream bytes in `results["streams"]`.
- `strings` (`bool`, default `True`): Include matched YARA string offsets and previews in `results["results"]`.
- `debug` (`bool`, default `False`): Print debug trace messages during parsing.
- `timeout` (`int`, default `0`): Maximum processing time in seconds (`0` for unlimited).
- `password` (`str` or `Sequence[str]`, default `None`): Password(s) to try when decrypting password-protected Office documents, ZIP archives (`ZipCrypto` & `WZ_AES`), and custom-key CaRT containers (tried before the built-in default password lists).
- `exploityara`, `execyara`, `pdfyara` (`str`, default `None`): Custom paths to override individual YARA rule files.
- `rules_dir` (`str` or `Path`, default `None`): Directory containing `quicksand_{exploits,exe,pdf}.yara` (takes precedence over `QUICKSAND_RULES_DIR`, installed rule packs, synced feeds, and bundled rules).
- `enable_ai` (`bool`, default `None`): Enable AI/RAG prompt-injection scanning using Pro `quicksand_ai_safety.yara` (also controlled via `QUICKSAND_ENABLE_AI=1`, `--ai-safety`, or explicit `aiyara=` path).
- `extrayara` (`str`, `Path`, or sequence of paths, default `None`): One or more additional custom YARA rule files to scan across every extracted stream (also controlled via `QUICKSAND_EXTRA_RULES` or repeatable `--extra-rules FILE`).

---

## Scoring & Risk Ratings

Each YARA signature defines metadata classifying the detection (`is_exploit`, `is_warning`, `is_feature`, `is_exe`), a `rank` score weight, and MITRE ATT&CK® technique IDs (`mitre`).

To prevent double-counting when the same content appears in both a raw stream and a decompressed child stream, QuickSand deduplicates each rule's score contribution per document while recording all matching stream locations in `results["results"]`.

| Rating | Risk Label | Criteria |
| :---: | :--- | :--- |
| `0` | `nothing detected` | `score == 0` (only benign or informational `rank = 0` features present) |
| `1` | `risky active content` | Low-to-moderate active content warnings (`1 <= score < 6`) |
| `2` | `high risk active content` / `risk of exploit` | Embedded executable (`execute >= 1`), single low-rank exploit indicator, or cumulative warning `score >= 6` |
| `3` | `high risk of exploit` | Confirmed exploit with `score >= 10`, multiple distinct exploits (`exploit >= 2`), or executable paired with exploit/high warning score |

For live interactive scanning, REST API access, and MCP server integration, visit [malwaretracker.com](https://malwaretracker.com/) ([API & MCP docs](https://malwaretracker.com/api.html)).

---

## Signature Feeds & Licensing

- **Engine License:** MIT ([LICENSE](LICENSE)) — free to embed in commercial, enterprise, and air-gapped pipelines.
- **Community YARA Signatures:** Detection Rule License 1.1 (DRL 1.1) ([RULES_LICENSE.md](RULES_LICENSE.md)) — 263+ bundled Office, PDF, archive, and executable signatures.
- **QuickSand Pro Signature Feed ([malwaretracker.com](https://malwaretracker.com/#pricing)):** Commercial subscription for SOCs, DFIR teams, and production ingestion pipelines:
  - **60-day early access** to newly authored Office, PDF, RTF, archive, and executable CVE signatures ahead of the open-source repository.
  - **19 exclusive AI/RAG prompt-injection signatures** (`quicksand_ai_safety.yara`, Pro-only) enabled natively via `quicksand --ai-safety` or `QUICKSAND_ENABLE_AI=1`.
  - **One-command verified sync** (`quicksand --update-rules`) over HTTPS with SHA-256 verification, `yara.compile()` pre-swap validation, and atomic file replacement—plus private `quicksand-rules-pro` Python wheel packaging for CI/CD and air-gapped environments. See [docs/RULES_FEED.md](docs/RULES_FEED.md) for setup details.

```bash
# Sync Pro CVE + AI/RAG signatures from api.malwaretracker.com
export MALWARETRACKER_API_KEY="mt_live_..."
quicksand --update-rules

# Scan with Pro exploit rules + exclusive AI/RAG prompt-injection rules
quicksand --ai-safety suspicious.pdf

# Add your own custom YARA rules alongside QuickSand signatures
quicksand --extra-rules internal_rules.yara suspicious.doc

# Inspect active signature paths, sources, and SHA-256 digests
quicksand --rules-info
```

---

## Using QuickSand?

[Let us know](https://tylabs.com) @tylabs

## Issues and Project Home

[QuickSand GitHub](https://github.com/tylabs/quicksand/)
