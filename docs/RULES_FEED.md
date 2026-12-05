# QuickSand Signature Feeds (Community & Pro)

QuickSand separates its open-source analysis engine from its YARA signature feeds:

- **QuickSand Engine (`quicksand.py`):** Open-source under the [MIT License](../LICENSE).
- **Community Signatures (`quicksand_{exploits,exe,pdf}.yara`):** Bundled with QuickSand under the **Detection Rule License 1.1 (DRL 1.1)** ([RULES_LICENSE.md](../RULES_LICENSE.md)).
- **QuickSand Pro Feed ([malwaretracker.com](https://malwaretracker.com/)):** Commercial feed delivering newly authored document/PDF/executable CVE signatures 60 days ahead of the open-source release, plus AI/RAG prompt-injection detection rules (`quicksand_ai_safety.yara`).

---

## Syncing Pro Signatures via CLI

Subscribers with an active `malwaretracker.com` Business Pro or Annual Pro YARA Feed key (`mt_live_...`) can sync the latest signatures locally:

```bash
export MALWARETRACKER_API_KEY="mt_live_..."
quicksand --update-rules   # (or: quicksand --update)

# Subsequent scans automatically use the synced Pro signatures:
quicksand suspicious.doc

# Enable Pro AI/RAG prompt-injection scanning (quicksand_ai_safety.yara):
quicksand --ai-safety suspicious.pdf
# Or persistently via environment variable:
export QUICKSAND_ENABLE_AI=1

# Add any custom SOC / DLP YARA rule files across all extracted streams:
quicksand --extra-rules /etc/quicksand/custom_soc.yara suspicious.doc
# Or via QUICKSAND_EXTRA_RULES=/path/a.yara:/path/b.yara
```

You can also pass flags explicitly or override the feed URL for internal mirrors:

```bash
quicksand --update-rules \
  --api-key "$MALWARETRACKER_API_KEY" \
  --feed-url https://api.malwaretracker.com/v1/rules \
  --rules-dir /opt/quicksand/rules
```

Built-in update safeguards:
- **HTTPS-only** transport (rejects plaintext HTTP on non-loopback hosts and strips credentials on cross-origin redirects).
- **SHA-256 verification** of every downloaded rule file against the feed manifest.
- **Pre-swap YARA compilation** (`yara.compile()`) in a staging directory before atomically replacing active files (`os.replace()`). A failed or corrupted update never overwrites working rules.
- **ETag / `304 Not Modified`** and local SHA-256 short-circuiting for low-overhead cron or CI jobs.

---

## Alternative: Private Python Rule Pack (`quicksand-rules-pro`)

For Python services and container images, QuickSand automatically discovers installed rule-pack packages that register the `quicksand.rules` entry point (`importlib.metadata`):

```bash
pip install quicksand-rules-pro
```

---

## Rule Resolution Priority

QuickSand resolves `quicksand_exploits.yara`, `quicksand_exe.yara`, `quicksand_pdf.yara` (and optional `quicksand_ai_safety.yara`) in strict priority order and **never trusts the current working directory**:

1. Explicit CLI flags (`-e`, `-x`, `-a`) or constructor arguments (`exploityara=`, `execyara=`, `pdfyara=`)
2. `--rules-dir DIR` CLI flag or `rules_dir=` constructor argument
3. `QUICKSAND_RULES_DIR` environment variable
4. Installed `quicksand.rules` Python entry-point package (e.g. `quicksand-rules-pro`)
5. Local synced feed directory (`~/.local/share/quicksand/rules` on macOS/Linux, `%LOCALAPPDATA%\quicksand\rules` on Windows, or `QUICKSAND_RULES_CACHE_DIR`)
6. Bundled DRL 1.1 Community rules inside the QuickSand package or PyInstaller binary

Inspect active rule paths, resolution sources, SHA-256 digests, and feed version at any time:

```bash
quicksand --rules-info
```
