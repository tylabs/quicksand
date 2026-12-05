#!/usr/bin/env python3
"""Tests for QuickSand rule resolution, authenticated feed sync, and Cloud Run feed endpoints."""

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib
import inspect
import json
import os
from pathlib import Path
import sys
import tempfile
import threading

import yara

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from quicksand import get_rules_info, quicksand as qs_cls, update_rules

qm = importlib.import_module("quicksand.quicksand")


def _load_cloud_run_main():
    gcloud_dir = str(REPO_ROOT / "gcloud" / "function")
    if gcloud_dir not in sys.path:
        sys.path.insert(0, gcloud_dir)
    return importlib.import_module("main")


class _SimpleMonkeyPatch:
    def __init__(self):
        self._undo = []
        self._env_undo = []

    def setattr(self, obj, name, value):
        orig = getattr(obj, name)
        self._undo.append((obj, name, orig))
        setattr(obj, name, value)

    def setenv(self, name, value):
        had = name in os.environ
        orig = os.environ.get(name)
        self._env_undo.append((name, had, orig))
        os.environ[name] = str(value)

    def delenv(self, name, raising=True):
        had = name in os.environ
        orig = os.environ.get(name)
        if not had and raising:
            raise KeyError(name)
        self._env_undo.append((name, had, orig))
        os.environ.pop(name, None)

    def restore(self):
        for obj, name, orig in reversed(self._undo):
            setattr(obj, name, orig)
        self._undo.clear()
        for name, had, orig in reversed(self._env_undo):
            if had:
                os.environ[name] = orig
            else:
                os.environ.pop(name, None)
        self._env_undo.clear()


class _FakeBlob:
    def __init__(self, store, name):
        self._store = store
        self.name = name
        self.metadata = {}
        self.size = None
        self.updated = None

    def reload(self):
        if self.name not in self._store:
            raise RuntimeError("404 Not Found")
        entry = self._store[self.name]
        data = entry["data"] if isinstance(entry, dict) else entry
        self.size = len(data)
        self.metadata = entry.get("metadata", {}) if isinstance(entry, dict) else {}

    def download_as_bytes(self):
        if self.name not in self._store:
            raise RuntimeError("404 Not Found")
        entry = self._store[self.name]
        return entry["data"] if isinstance(entry, dict) else entry

    def upload_from_string(self, payload, content_type=None):
        self._store[self.name] = {
            "data": payload.encode("utf-8") if isinstance(payload, str) else payload,
            "content_type": content_type,
        }


class _FakeBucket:
    def __init__(self, store):
        self._store = store

    def blob(self, name):
        return _FakeBlob(self._store, name)

    def get_blob(self, name):
        if name not in self._store:
            return None
        b = _FakeBlob(self._store, name)
        b.reload()
        return b


class _FakeStorageClient:
    def __init__(self, store):
        self._store = store

    def bucket(self, _name):
        return _FakeBucket(self._store)


class _FakeRequest:
    def __init__(self, method="GET", path="/", args=None, headers=None, data=b""):
        self.method = method
        self.path = path
        self.args = args or {}
        self.headers = headers or {}
        self._data = data
        self.query_string = b""
        self.remote_addr = "127.0.0.1"

    def get_data(self, cache=True):
        return self._data


def _write_minimal_rule_set(target_dir: Path, marker: str, rule_prefix: str, *, include_ai: bool = False) -> dict:
    target_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "quicksand_exploits.yara": (
            f'rule {rule_prefix}_exploit {{\n'
            f'  meta:\n    is_exploit = true\n    rank = 10\n    desc = "test {marker}"\n'
            f'  strings:\n    $a = "{marker}"\n'
            f'  condition:\n    $a\n}}\n'
        ),
        "quicksand_exe.yara": f'rule {rule_prefix}_exe {{ condition: false }}\n',
        "quicksand_pdf.yara": (
            f'rule {rule_prefix}_pdf {{\n'
            f'  meta:\n    is_exploit = true\n    rank = 10\n    desc = "pdf {marker}"\n'
            f'  strings:\n    $a = "{marker}"\n'
            f'  condition:\n    $a\n}}\n'
        ),
    }
    if include_ai:
        files["quicksand_ai_safety.yara"] = (
            f'rule {rule_prefix}_ai {{\n'
            f'  meta:\n    is_ai_safety = true\n    desc = "ai {marker}"\n'
            f'  strings:\n    $a = "AI_{marker}"\n'
            f'  condition:\n    $a\n}}\n'
        )
    manifest_files = {}
    for fname, content in files.items():
        p = target_dir / fname
        p.write_text(content, encoding="utf-8")
        raw = p.read_bytes()
        manifest_files[fname] = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size": len(raw),
            "rule_count": 1,
        }
    return manifest_files


def _start_feed_server(handler_cls):
    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def test_rule_resolution_precedence_and_traversal_rejection(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        explicit_dir = root / "explicit"
        env_dir = root / "env"
        ep_dir = root / "entrypoint"
        cache_dir = root / "cache"

        _write_minimal_rule_set(explicit_dir, "EXPLICIT_PRO_MARKER", "explicit")
        _write_minimal_rule_set(env_dir, "ENV_PRO_MARKER", "env")
        _write_minimal_rule_set(ep_dir, "WHEEL_PRO_MARKER", "wheel")
        _write_minimal_rule_set(cache_dir, "SYNCED_PRO_MARKER", "synced")

        monkeypatch.setenv("QUICKSAND_RULES_CACHE_DIR", str(cache_dir))
        monkeypatch.delenv("QUICKSAND_RULES_DIR", raising=False)
        monkeypatch.setattr(qm, "_discover_entrypoint_rules_dir", lambda: None)

        p, src = qm._resolve_yara_with_source("quicksand_exploits.yara")
        assert Path(p) == cache_dir / "quicksand_exploits.yara"
        assert src == "synced_feed"

        monkeypatch.setattr(qm, "_discover_entrypoint_rules_dir", lambda: ep_dir)
        p, src = qm._resolve_yara_with_source("quicksand_exploits.yara")
        assert Path(p) == ep_dir / "quicksand_exploits.yara"
        assert src == "entrypoint"

        monkeypatch.setenv("QUICKSAND_RULES_DIR", str(env_dir))
        p, src = qm._resolve_yara_with_source("quicksand_exploits.yara")
        assert Path(p) == env_dir / "quicksand_exploits.yara"
        assert src == "env_dir"

        p, src = qm._resolve_yara_with_source("quicksand_exploits.yara", rules_dir=explicit_dir)
        assert Path(p) == explicit_dir / "quicksand_exploits.yara"
        assert src == "explicit_dir"

        sample_pdf = b"%PDF-1.5\n1 0 obj\n(EXPLICIT_PRO_MARKER)\nendobj\n%%EOF\n"
        q = qs_cls(sample_pdf, rules_dir=explicit_dir, timeout=5)
        q.process()
        assert q.results["exploit"] >= 1
        assert "explicit_pdf" in json.dumps(q.results["results"])

        for bad_name in ("../evil.yara", "sub/evil.yara", "a\\b.yara", ""):
            try:
                qm._resolve_default_yara_path(bad_name)
                raise AssertionError(f"Expected ValueError for {bad_name!r}")
            except ValueError:
                pass


def test_update_rules_end_to_end_and_security_guards(monkeypatch):
    for bad_url in (
        "http://api.malwaretracker.com/v1/rules",
        "https://user:pass@api.malwaretracker.com/v1/rules",
        "ftp://api.malwaretracker.com/rules",
        "https://api.malwaretracker.com/rules\r\nX-Evil: 1",
    ):
        try:
            qm._validate_feed_url(bad_url)
            raise AssertionError(f"Expected ValueError for {bad_url!r}")
        except ValueError:
            pass

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src_v1 = root / "src_v1"
        src_v2 = root / "src_v2"
        target_dir = root / "client_cache"

        files_v1 = _write_minimal_rule_set(src_v1, "FEED_V1_MARKER", "feedv1", include_ai=True)
        files_v2 = _write_minimal_rule_set(src_v2, "FEED_V2_MARKER", "feedv2", include_ai=True)

        state = {
            "version": "2026.12.05.1",
            "etag": '"pro-v1"',
            "src_dir": src_v1,
            "files": files_v1,
            "corrupt_sha": False,
            "corrupt_yara": False,
        }

        class FeedHandler(BaseHTTPRequestHandler):
            def log_message(self, _fmt, *_args):
                return

            def do_GET(self):
                if self.headers.get("X-API-Key") != "mt_live_secret_token":
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"error":"unauthorized"}')
                    return

                if self.path == "/v1/rules/manifest":
                    if self.headers.get("If-None-Match") == state["etag"]:
                        self.send_response(304)
                        self.send_header("ETag", state["etag"])
                        self.end_headers()
                        return
                    files_copy = {}
                    for fn, meta in state["files"].items():
                        entry = dict(meta)
                        if state["corrupt_sha"] and fn == "quicksand_exploits.yara":
                            entry["sha256"] = "0" * 64
                        files_copy[fn] = entry
                    payload = json.dumps(
                        {
                            "version": state["version"],
                            "tier": "pro",
                            "built_at": "2026-12-05T12:00:00+00:00",
                            "files": files_copy,
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("ETag", state["etag"])
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                if self.path.startswith("/v1/rules/file/"):
                    fname = self.path[len("/v1/rules/file/") :]
                    raw = (state["src_dir"] / fname).read_bytes()
                    if state["corrupt_yara"] and fname == "quicksand_exploits.yara":
                        raw = b"rule broken_syntax { condition: (((( }"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                self.send_response(404)
                self.end_headers()

        server, base_url = _start_feed_server(FeedHandler)
        feed_url = f"{base_url}/v1/rules"
        try:
            try:
                update_rules(api_key="wrong_key", feed_url=feed_url, target_dir=target_dir)
                raise AssertionError("Expected 401 failure")
            except RuntimeError as exc:
                assert "401" in str(exc)

            res1 = update_rules(api_key="mt_live_secret_token", feed_url=feed_url, target_dir=target_dir)
            assert res1["updated"] is True
            assert res1["version"] == "2026.12.05.1"
            assert (target_dir / "manifest.json").is_file()
            assert (target_dir / "quicksand_ai_safety.yara").is_file()
            assert "FEED_V1_MARKER" in (target_dir / "quicksand_exploits.yara").read_text(encoding="utf-8")

            res_cached = update_rules(api_key="mt_live_secret_token", feed_url=feed_url, target_dir=target_dir)
            assert res_cached["updated"] is False
            assert res_cached["status"] == "up_to_date"

            # SHA-256 mismatch aborts and leaves v1 intact
            state["version"] = "2026.12.05.2"
            state["etag"] = '"pro-v2-bad-sha"'
            state["src_dir"] = src_v2
            state["files"] = files_v2
            state["corrupt_sha"] = True
            try:
                update_rules(api_key="mt_live_secret_token", feed_url=feed_url, target_dir=target_dir)
                raise AssertionError("Expected SHA-256 mismatch error")
            except ValueError as exc:
                assert "SHA-256 mismatch" in str(exc)
            assert "FEED_V1_MARKER" in (target_dir / "quicksand_exploits.yara").read_text(encoding="utf-8")

            # Broken YARA syntax aborts and leaves v1 intact
            state["corrupt_sha"] = False
            state["corrupt_yara"] = True
            broken_bytes = b"rule broken_syntax { condition: (((( }"
            state["files"] = dict(files_v2)
            state["files"]["quicksand_exploits.yara"] = {
                "sha256": hashlib.sha256(broken_bytes).hexdigest(),
                "size": len(broken_bytes),
            }
            state["etag"] = '"pro-v2-bad-yara"'
            try:
                update_rules(api_key="mt_live_secret_token", feed_url=feed_url, target_dir=target_dir)
                raise AssertionError("Expected YARA compile failure")
            except ValueError as exc:
                assert "failed YARA compilation" in str(exc)
            assert "FEED_V1_MARKER" in (target_dir / "quicksand_exploits.yara").read_text(encoding="utf-8")

            # Clean v2 update atomically swaps all 4 files
            state["corrupt_yara"] = False
            state["files"] = files_v2
            state["etag"] = '"pro-v2-good"'
            res2 = update_rules(api_key="mt_live_secret_token", feed_url=feed_url, target_dir=target_dir)
            assert res2["updated"] is True
            assert "FEED_V2_MARKER" in (target_dir / "quicksand_exploits.yara").read_text(encoding="utf-8")
            assert "AI_FEED_V2_MARKER" in (target_dir / "quicksand_ai_safety.yara").read_text(encoding="utf-8")

            info = get_rules_info(rules_dir=target_dir)
            assert info["manifest"]["version"] == "2026.12.05.2"
            assert info["manifest"]["tier"] == "pro"
            assert "quicksand_ai_safety.yara" in info["files"]
        finally:
            server.shutdown()
            server.server_close()


def test_cloud_run_feed_endpoints_watermarking_and_live_gcs_rules(monkeypatch):
    crm = _load_cloud_run_main()

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        pro_dir = root / "pro_rules"
        saas_dir = root / "saas_rules"
        pro_files = _write_minimal_rule_set(pro_dir, "CLOUD_PRO_SIGNATURE_XYZ", "cloudpro")
        saas_files = _write_minimal_rule_set(saas_dir, "SAAS_EXCLUSIVE_ZERO_DAY", "saaszero")

        pro_manifest = {
            "version": "2026.12.05.7",
            "tier": "pro",
            "built_at": "2026-12-05T12:00:00+00:00",
            "rule_counts": {"exploits": 1, "exe": 1, "pdf": 1},
            "files": pro_files,
        }
        saas_manifest = {
            "version": "2026.12.05.8",
            "tier": "saas",
            "built_at": "2026-12-05T12:05:00+00:00",
            "rule_counts": {"exploits": 1, "exe": 1, "pdf": 1},
            "files": saas_files,
        }

        tok_acme = "qs_live_acme_test_key_001"
        tok_beta = "qs_live_beta_test_key_002"
        tok_rev = "qs_live_revoked_test_key_003"
        tok_exp = "qs_live_expired_test_key_004"

        reg_data = {
            hashlib.sha256(tok_acme.encode()).hexdigest(): {
                "customer_id": "acme-corp",
                "tier": "pro",
                "status": "active",
                "expires_at": "2030-01-01T00:00:00+00:00",
            },
            hashlib.sha256(tok_beta.encode()).hexdigest(): {
                "customer_id": "beta-soc",
                "tier": "pro",
                "status": "active",
                "expires_at": "2030-01-01T00:00:00+00:00",
            },
            hashlib.sha256(tok_rev.encode()).hexdigest(): {
                "customer_id": "revoked-org",
                "tier": "pro",
                "status": "revoked",
                "expires_at": "2030-01-01T00:00:00+00:00",
            },
            hashlib.sha256(tok_exp.encode()).hexdigest(): {
                "customer_id": "expired-org",
                "tier": "pro",
                "status": "active",
                "expires_at": "2020-01-01T00:00:00+00:00",
            },
        }

        store = {
            "config/feed_keys.json": json.dumps(reg_data).encode("utf-8"),
            "rules/pro/manifest.json": json.dumps(pro_manifest).encode("utf-8"),
            "rules/saas/manifest.json": json.dumps(saas_manifest).encode("utf-8"),
            "new/saas-doc-1": {
                "data": b"%PDF-1.6\n1 0 obj\n(SAAS_EXCLUSIVE_ZERO_DAY)\nendobj\n%%EOF\n",
                "metadata": {"original-filename": "zero.pdf", "ip": "198.51.100.2"},
            },
        }
        for fn in crm.ALLOWED_RULE_FILENAMES:
            store[f"rules/pro/{fn}"] = (pro_dir / fn).read_bytes()
            store[f"rules/saas/{fn}"] = (saas_dir / fn).read_bytes()

        monkeypatch.setattr(crm, "qs_bucket_name", "qs-private-bucket")
        monkeypatch.setattr(crm, "storage_client", _FakeStorageClient(store))
        monkeypatch.setenv("K_SERVICE", "quicksand-api")
        monkeypatch.setenv("QS_URL", "https://api.malwaretracker.com")
        monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "malwaretracker-prod")
        monkeypatch.setenv("QS_FEED_KEYS_BLOB", "config/feed_keys.json")
        monkeypatch.setenv("QS_FEED_WATERMARK_SECRET", "super-secret-watermark-key")
        monkeypatch.setenv("QS_RULES_PREFIX", "rules/saas")
        monkeypatch.setenv("QS_LIVE_RULES_DIR", str(root / "live_rules"))
        crm._feed_keys_cache["loaded_at"] = None
        crm._feed_bundle_cache.clear()
        crm._live_rules_state.update({"last_checked": None, "version": None, "rules_dir": None})

        _, st_unauth = crm.quicksand_combined(_FakeRequest("GET", "/rules/manifest"))
        assert st_unauth == 401

        _, st_rev = crm.quicksand_combined(
            _FakeRequest("GET", "/rules/manifest", headers={"X-API-Key": tok_rev})
        )
        assert st_rev == 403

        _, st_exp = crm.quicksand_combined(
            _FakeRequest("GET", "/rules/manifest", headers={"Authorization": f"Bearer {tok_exp}"})
        )
        assert st_exp == 403

        resp_a, st_a = crm.quicksand_combined(
            _FakeRequest("GET", "/rules/manifest", headers={"X-API-Key": tok_acme})
        )
        assert st_a == 200
        man_a = json.loads(resp_a.get_data(as_text=True))
        etag_a = resp_a.headers["ETag"]

        _, st_304 = crm.quicksand_combined(
            _FakeRequest(
                "GET",
                "/rules/manifest",
                headers={"X-API-Key": tok_acme, "If-None-Match": etag_a},
            )
        )
        assert st_304 == 304

        file_resp_a, st_fa = crm.quicksand_combined(
            _FakeRequest("GET", "/rules/file/quicksand_exploits.yara", headers={"X-API-Key": tok_acme})
        )
        assert st_fa == 200
        bytes_a = file_resp_a.get_data(as_text=False)
        assert hashlib.sha256(bytes_a).hexdigest() == man_a["files"]["quicksand_exploits.yara"]["sha256"]
        assert b"lic=" in bytes_a
        assert b"acme-corp" not in bytes_a
        yara.compile(source=bytes_a.decode("utf-8"))

        file_resp_b, st_fb = crm.quicksand_combined(
            _FakeRequest(
                "GET",
                "/rules/file/quicksand_exploits.yara",
                headers={"Authorization": f"Bearer {tok_beta}"},
            )
        )
        assert st_fb == 200
        assert file_resp_b.get_data(as_text=False) != bytes_a

        _, st_bad_fn = crm.quicksand_combined(
            _FakeRequest("GET", "/rules/file/../secrets.json", headers={"X-API-Key": tok_acme})
        )
        assert st_bad_fn == 400

        # OIDC proxy auth + live GCS rules on /analyze
        monkeypatch.delenv("K_SERVICE", raising=False)
        monkeypatch.setenv("QS_REQUIRE_AUTH", "1")
        monkeypatch.setattr(
            crm.google_id_token,
            "verify_oauth2_token",
            lambda _tok, _req: {
                "iss": "https://accounts.google.com",
                "aud": "https://api.malwaretracker.com/analyze",
                "email": "proxy-sa@malwaretracker-prod.iam.gserviceaccount.com",
                "email_verified": True,
            },
        )
        resp_an, st_an = crm.quicksand_combined(
            _FakeRequest(
                "GET",
                "/analyze",
                args={"uuid": "saas-doc-1", "rerun": "1"},
                headers={"Authorization": "Bearer hdr.payload.sig"},
            )
        )
        assert st_an == 200
        report = json.loads(resp_an.get_data(as_text=True))
        assert report["exploit"] >= 1
        assert "saaszero_pdf" in json.dumps(report["results"])

        # Full HTTP bridge: QuickSand client syncing from Cloud Run handler
        class CloudRunBridge(BaseHTTPRequestHandler):
            def log_message(self, _fmt, *_args):
                return

            def do_GET(self):
                req_obj = _FakeRequest(
                    method="GET",
                    path=self.path,
                    headers={k: v for k, v in self.headers.items()},
                )
                resp_obj, st_code = crm.quicksand_combined(req_obj)
                self.send_response(st_code)
                for hk, hv in resp_obj.headers.items():
                    self.send_header(hk, hv)
                self.end_headers()
                if st_code != 304:
                    self.wfile.write(resp_obj.get_data(as_text=False))

        server, base_url = _start_feed_server(CloudRunBridge)
        try:
            client_dir = root / "synced_from_cloud_run"
            sync_res = update_rules(
                api_key=tok_acme,
                feed_url=f"{base_url}/rules",
                target_dir=client_dir,
            )
            assert sync_res["updated"] is True
            assert sync_res["version"] == "2026.12.05.7"
            assert "CLOUD_PRO_SIGNATURE_XYZ" in (client_dir / "quicksand_exploits.yara").read_text(
                encoding="utf-8"
            )
        finally:
            server.shutdown()
            server.server_close()


def test_extra_rules_and_enable_ai_safety_scanning(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        pro_dir = root / "pro_rules"
        _write_minimal_rule_set(pro_dir, "PRO_BASE", "probase", include_ai=True)

        custom_rule = root / "soc_dlp.yara"
        custom_rule.write_text(
            'rule soc_confidential_marker {\n'
            '  meta:\n    is_warning = true\n    rank = 6\n    sigtype = "soc_dlp"\n    desc = "SOC DLP marker"\n'
            '  strings:\n    $s = "TOP_SECRET_CANARY_99"\n'
            '  condition:\n    $s\n}\n',
            encoding="utf-8",
        )

        # 1. Default (enable_ai=False): AI safety rule does NOT run automatically
        pdf_ai = b"%PDF-1.6\n1 0 obj\n(AI_PRO_BASE)\nendobj\n%%EOF\n"
        q_off = qs_cls(pdf_ai, rules_dir=pro_dir, timeout=5)
        q_off.process()
        assert "probase_ai" not in json.dumps(q_off.results["results"])

        # 2. enable_ai=True automatically resolves quicksand_ai_safety.yara from rules_dir
        q_on = qs_cls(pdf_ai, rules_dir=pro_dir, enable_ai=True, timeout=5)
        q_on.process()
        assert "probase_ai" in json.dumps(q_on.results["results"])

        # 3. QUICKSAND_ENABLE_AI=1 env var enables it automatically (and catches Unicode Tag smuggling!)
        monkeypatch.setenv("QUICKSAND_ENABLE_AI", "1")
        tag_smuggled = "".join(chr(0xE0000 + ord(c)) for c in "AI_PRO_BASE").encode("utf-8")
        pdf_tag = b"%PDF-1.6\n1 0 obj\n(" + tag_smuggled + b")\nendobj\n%%EOF\n"
        q_env = qs_cls(pdf_tag, rules_dir=pro_dir, timeout=5)
        q_env.process()
        assert "probase_ai" in json.dumps(q_env.results["results"])
        monkeypatch.delenv("QUICKSAND_ENABLE_AI", raising=False)

        # 4. enable_ai=True skips gracefully when quicksand_ai_safety.yara is absent (Community install)
        comm_dir = root / "comm_only"
        _write_minimal_rule_set(comm_dir, "COMM_ONLY", "commonly", include_ai=False)
        q_graceful = qs_cls(pdf_ai, rules_dir=comm_dir, enable_ai=True, timeout=5)
        q_graceful.process()
        assert q_graceful.aiyara is None
        assert q_graceful.extrarules == []

        # 5. Generic extrayara + QUICKSAND_EXTRA_RULES scan arbitrary custom YARA rulesets
        q_extra = qs_cls(
            b"Document containing TOP_SECRET_CANARY_99 inside body.",
            rules_dir=comm_dir,
            extrayara=custom_rule,
            timeout=5,
        )
        q_extra.process()
        assert q_extra.results["warning"] >= 1
        assert q_extra.results["score"] >= 6
        assert "soc_confidential_marker" in json.dumps(q_extra.results["results"])

        monkeypatch.setenv("QUICKSAND_EXTRA_RULES", str(custom_rule))
        q_extra_env = qs_cls(
            b"Env extra rules test TOP_SECRET_CANARY_99",
            rules_dir=comm_dir,
            timeout=5,
        )
        q_extra_env.process()
        assert "soc_confidential_marker" in json.dumps(q_extra_env.results["results"])
        monkeypatch.delenv("QUICKSAND_EXTRA_RULES", raising=False)

        # 6. CLI flags --ai-safety and --extra-rules work end-to-end
        sample_file = root / "sample.pdf"
        sample_file.write_bytes(b"%PDF-1.6\n1 0 obj\n(AI_PRO_BASE TOP_SECRET_CANARY_99)\nendobj\n%%EOF\n")
        out_json = root / "report.json"
        qm.main([
            "--rules-dir", str(pro_dir),
            "--ai-safety",
            "--extra-rules", str(custom_rule),
            "-o", str(out_json),
            str(sample_file),
        ])
        report = json.loads(out_json.read_text(encoding="utf-8"))
        rep_text = json.dumps(report["results"])
        assert "probase_ai" in rep_text
        assert "soc_confidential_marker" in rep_text


if __name__ == "__main__":
    ran = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            mp = _SimpleMonkeyPatch()
            try:
                if "monkeypatch" in inspect.signature(fn).parameters:
                    fn(mp)
                else:
                    fn()
                print(f"PASS: {name}")
                ran += 1
            finally:
                mp.restore()
    print(f"All {ran} rules feed test functions passed.")
