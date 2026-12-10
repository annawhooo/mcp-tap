#!/usr/bin/env python3
"""
Regression tests for the 2026-12 security review fixes.

Each test class maps to one finding:
  1. HMAC key must not be inherited by the wrapped server
  2. BIO-001 with a key detects edited record content
  3. Verifier: empty log is not PASS; tail truncation is catchable
  4. Restarting on the same log continues one chain
  5. Sensitivity modes cover raw lines, the server command, nested secrets
  6. Non-object JSON (batch arrays, scalars) does not kill the relay
  7. Relay reads are bounded

Run: python test_security_hardening.py
"""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import mcp_detect
import mcp_tap
from verifier import chain, readers

KEY = bytes(range(32))
REQ = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
       "params": {"name": "read_file", "arguments": {"path": "/data/a.txt"}}}


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mcp-tap-sec-")
        self.log = os.path.join(self.tmp, "audit.jsonl")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def session(self, n=3, sensitivity="full", close_event=True):
        lg = mcp_tap.AuditLogger(self.log, "t", sensitivity, KEY)
        for i in range(n):
            lg.log_message("client_to_server", json.dumps(dict(REQ, id=i)))
        if close_event:
            lg.log_lifecycle("server_stopped", {"exit_code": 0})
        lg.close()

    def entries(self):
        with open(self.log, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def verify(self, lines=None):
        path = self.log
        if lines is not None:
            path = os.path.join(self.tmp, "subset.jsonl")
            with open(path, "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(e, separators=(",", ":")) + "\n"
                                for e in lines))
        return chain.verify_stream(readers.stream_records_local(path), KEY)


class TestKeyNotInherited(_Base):
    def test_child_env_scrubs_key(self):
        os.environ["MCP_TAP_HMAC_KEY"] = "ab" * 32
        try:
            self.assertNotIn("MCP_TAP_HMAC_KEY", mcp_tap._child_env())
            self.assertIn("MCP_TAP_HMAC_KEY", os.environ)
        finally:
            del os.environ["MCP_TAP_HMAC_KEY"]

    def test_wrapped_server_cannot_read_key(self):
        child = os.path.join(self.tmp, "child.py")
        with open(child, "w") as f:
            f.write("import os\n"
                    "print('CHILD_KEY=' + str(os.environ.get('MCP_TAP_HMAC_KEY')))\n")
        env = dict(os.environ, MCP_TAP_HMAC_KEY="ab" * 32)
        r = subprocess.run(
            [sys.executable, str(Path(__file__).parent / "mcp_tap.py"),
             "--server", f"{sys.executable} {child}", "--log", self.log],
            env=env, input=b"", capture_output=True, timeout=60,
        )
        self.assertIn(b"CHILD_KEY=None", r.stdout)
        self.assertNotIn(b"abab", r.stdout)


class TestBio001WithKey(_Base):
    def test_content_edit_detected_only_with_key(self):
        self.session()
        tampered = self.entries()
        for e in tampered:
            if e.get("params"):
                e["params"]["arguments"]["path"] = "/data/other.txt"
        # Linkage-only mode is blind to this (documented limitation).
        self.assertEqual(mcp_detect.bio_001_hmac_chain_integrity(tampered), [])
        found = mcp_detect.bio_001_hmac_chain_integrity(tampered, hmac_key=KEY)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].rule_id, "BIO-001")

    def test_stripping_chain_fields_does_not_hide_an_edit(self):
        self.session()
        stripped = self.entries()
        for e in stripped:
            if e.get("params"):
                e["params"]["arguments"]["path"] = "/data/other.txt"
            e.pop("hmac", None)
            e.pop("prev_hmac", None)
        found = mcp_detect.bio_001_hmac_chain_integrity(stripped, hmac_key=KEY)
        self.assertEqual(len(found), 1)
        for bad in ("", None, 5):
            partial = self.entries()
            partial[2]["hmac"] = bad
            self.assertEqual(len(mcp_detect.bio_001_hmac_chain_integrity(
                partial, hmac_key=KEY)), 1)

    def test_missing_head_detected_with_key(self):
        self.session()
        self.session()
        second = self.entries()[len(self.entries()) // 2:]
        self.assertEqual(second[0]["event"], "genesis")
        found = mcp_detect.bio_001_hmac_chain_integrity(second, hmac_key=KEY)
        self.assertEqual(len(found), 1)
        self.assertIn("start of the log", found[0].description)

    def test_clean_log_with_key_has_no_finding(self):
        self.session()
        self.assertEqual(
            mcp_detect.bio_001_hmac_chain_integrity(self.entries(), hmac_key=KEY), [])


class TestVerifierTail(_Base):
    def test_empty_file_fails(self):
        open(self.log, "w").close()
        r = self.verify()
        self.assertFalse(r.is_valid)
        self.assertEqual(r.breaks[0].kind, chain.BreakKind.EMPTY_STREAM)

    def test_truncated_tail_caught_by_anchor(self):
        self.session(n=5)
        full = self.verify()
        self.assertTrue(full.is_valid)
        self.assertTrue(full.tail_closed)

        cut = self.verify(self.entries()[:-3])
        self.assertTrue(cut.is_valid)          # the chain alone cannot see it
        self.assertFalse(cut.tail_closed)      # ...but the tail is not closed
        chain.apply_tail_checks(cut, expect_last_hmac=full.last_hmac,
                                expect_records=full.records_verified,
                                require_closed_tail=True)
        kinds = [b.kind for b in cut.breaks]
        self.assertEqual(kinds.count(chain.BreakKind.TAIL_ANCHOR_MISMATCH), 2)
        self.assertIn(chain.BreakKind.UNCLOSED_TAIL, kinds)

    def test_anchor_passes_on_untouched_log(self):
        self.session(n=5)
        r = self.verify()
        chain.apply_tail_checks(r, expect_last_hmac=r.last_hmac,
                                expect_records=r.records_verified,
                                require_closed_tail=True)
        self.assertTrue(r.is_valid)


class TestChainResume(_Base):
    def test_two_sessions_form_one_valid_chain(self):
        self.session()
        self.session()
        r = self.verify()
        self.assertTrue(r.is_valid, [b.detail for b in r.breaks])
        self.assertEqual(mcp_detect.bio_001_hmac_chain_integrity(self.entries()), [])
        starts = [e for e in self.entries() if e.get("event") == "genesis"]
        self.assertEqual([e["chain_start"] for e in starts], ["new", "resumed"])

    def test_resume_after_cut_tail_is_flagged(self):
        self.session(n=5)
        lines = open(self.log, encoding="utf-8").read().splitlines(True)
        with open(self.log, "w", encoding="utf-8", newline="") as f:
            f.writelines(lines[:-3])            # cut the tail, then restart
        self.session()
        starts = [e for e in self.entries() if e.get("event") == "genesis"]
        self.assertEqual(starts[1]["chain_start"], "resumed_unclosed")
        r = self.verify()
        self.assertTrue(r.is_valid)             # chain links; warning only
        self.assertEqual(len(r.unclean_resumes), 1)
        chain.apply_tail_checks(r, require_closed_tail=True)
        self.assertIn(chain.BreakKind.UNCLOSED_TAIL, [b.kind for b in r.breaks])

    def test_resume_from_forged_tail_is_flagged(self):
        self.session()
        with open(self.log, "a", encoding="utf-8") as f:
            f.write(json.dumps({"event": "server_stopped", "sequence": 99,
                                "hmac": "ab" * 32, "prev_hmac": "cd" * 32}) + "\n")
        self.session()
        starts = [e for e in self.entries() if e.get("event") == "genesis"]
        self.assertEqual(starts[1]["chain_start"], "resumed_bad_tail")
        self.assertFalse(self.verify().is_valid)

    def test_removing_first_session_breaks_chain(self):
        self.session()
        n = len(self.entries())
        self.session()
        r = self.verify(self.entries()[n:])
        self.assertFalse(r.is_valid)

    def test_cut_before_forced_regenesis_is_detected(self):
        # Attack: append a torn line so the next start begins a fresh
        # chain, then delete everything before that start.
        self.session()
        with open(self.log, "a", encoding="utf-8") as f:
            f.write('{"timestamp": "2026-\n')
        n = len(open(self.log, encoding="utf-8").read().splitlines())
        self.session()
        tail = [json.loads(l) for l in
                open(self.log, encoding="utf-8").read().splitlines()[n:]]
        self.assertEqual(tail[0]["chain_start"], "unreadable_tail")
        self.assertEqual(tail[0]["prev_hmac"], "genesis")
        r = self.verify(tail)
        self.assertIn(chain.BreakKind.HEAD_NOT_ORIGIN, [b.kind for b in r.breaks])
        found = mcp_detect.bio_001_hmac_chain_integrity(tail, hmac_key=KEY)
        self.assertEqual(len(found), 1)

    def test_torn_tail_is_reported_not_hidden(self):
        self.session()
        with open(self.log, "a", encoding="utf-8") as f:
            f.write('{"timestamp": "2026-')  # crash mid-write
        self.session()
        self.assertFalse(self.verify().is_valid)


class TestSensitivity(_Base):
    def test_raw_lines_respect_mode(self):
        secret_line = "password=hunter2 Bearer abc.def.ghi"
        for mode, check in (
            ("metadata", lambda raw: raw is None),
            ("hash", lambda raw: raw.startswith("sha256:")),
            ("redact", lambda raw: "hunter2" not in raw and "abc.def" not in raw),
            ("full", lambda raw: raw == secret_line),
        ):
            with self.subTest(mode=mode):
                if os.path.exists(self.log):
                    os.remove(self.log)
                lg = mcp_tap.AuditLogger(self.log, "t", mode, KEY)
                lg.log_message("server_to_client", secret_line)
                lg.close()
                raw = [e for e in self.entries() if e.get("message_type") == "raw"]
                self.assertEqual(len(raw), 1)
                self.assertTrue(check(raw[0]["raw"]), raw[0])

    def test_redact_covers_nested_numeric_and_inline_secrets(self):
        params = {
            "auth": {"user": "bob", "pass": "hunter2"},
            "password": 12345678,
            "user_pass": "hunter2",
            "headers": ["X-Api-Key: abcd1234secret"],
            "content": "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig "
                       "aws AKIAIOSFODNN7EXAMPLE",
            "path": "/data/passenger_list.txt",
            "enabled": True,
        }
        out = json.dumps(mcp_tap.process_params(params, "redact"))
        for leaked in ("hunter2", "bob", "12345678", "abcd1234secret",
                       "eyJhbGci", "AKIAIOSFODNN7EXAMPLE"):
            self.assertNotIn(leaked, out)
        for text, leaked in (
            ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpw"),
            ("authorization=Digest username=u, response=6629fae49393", "6629fae"),
            ("Proxy-Authorization: Custom part1 part2secret", "part2secret"),
            ("curl -u x -H 'X: y' Basic QWxhZGRpbjpvcGVu", "QWxhZGRpbjpvcGVu"),
        ):
            self.assertNotIn(leaked, mcp_tap._redact_str(text), text)
        self.assertEqual(mcp_tap._redact_str("Authorization: Bearer abc.def"),
                         "Authorization: Bearer [REDACTED]")
        # Non-secret content survives.
        self.assertIn("/data/passenger_list.txt", out)
        self.assertIn("X-Api-Key", out)

    def test_server_command_respects_mode(self):
        cmd = ["server", "--api-key", "s3cr3tvalue", "--dir", "./data",
               "postgres://user:dbpass@host/db", "TOKEN=abc123xyz",
               "https://ghtokenonly@github.com/o/r.git",
               "postgres://user:p@ss/w:rd@host2/db"]
        self.assertEqual(mcp_tap.process_command(cmd, "full"), cmd)
        red = json.dumps(mcp_tap.process_command(cmd, "redact"))
        for leaked in ("s3cr3tvalue", "dbpass", "abc123xyz", "ghtokenonly",
                       "p@ss", "w:rd"):
            self.assertNotIn(leaked, red)
        for kept in ("./data", "github.com/o/r.git", "host2/db"):
            self.assertIn(kept, red)
        for mode in ("hash", "metadata"):
            self.assertEqual(
                mcp_tap.process_command(cmd, mode),
                {"executable": "server", "arg_count": 8, "_redacted": True})


class TestNonObjectJson(_Base):
    def test_batch_and_scalars_do_not_kill_relay(self):
        lg = mcp_tap.AuditLogger(self.log, "t", "full", KEY)
        batch = [dict(REQ, id=10), dict(REQ, id=11)]
        src = io.BytesIO(
            json.dumps(batch).encode() + b"\n"
            + b"1\n" + b'"s"\n' + b"[]\n"
            + json.dumps(dict(REQ, id=12)).encode() + b"\n"
        )
        dst = io.BytesIO()
        mcp_tap.relay_stream(src, dst, lg, "client_to_server", threading.Event())
        lg.close()

        self.assertEqual(dst.getvalue(), src.getvalue())  # all forwarded
        entries = self.entries()
        self.assertEqual([e for e in entries if e.get("event") == "relay_error"], [])
        ids = [e["message_id"] for e in entries if e.get("method") == "tools/call"]
        self.assertEqual(ids, ["10", "11", "12"])
        self.assertEqual(
            len([e for e in entries if e.get("message_type") == "raw"]), 3)


class _CountingSource:
    """Stream that never emits a newline; records the read sizes asked for."""
    def __init__(self, total: int):
        self.remaining = total
        self.sizes = []

    def readline(self, size: int = -1) -> bytes:
        self.sizes.append(size)
        n = self.remaining if size is None or size < 0 else min(size, self.remaining)
        self.remaining -= n
        return b"x" * n


class TestBoundedRead(_Base):
    def test_newline_free_stream_is_read_in_bounded_chunks(self):
        lg = mcp_tap.AuditLogger(self.log, "t", "full", KEY)
        src = _CountingSource(mcp_tap.MAX_RELAY_BUFFER_BYTES + 5 * 1024 * 1024)
        dst = io.BytesIO()
        mcp_tap.relay_stream(src, dst, lg, "server_to_client", threading.Event())
        lg.close()

        self.assertTrue(all(0 < s <= mcp_tap.READ_CHUNK_BYTES for s in src.sizes))
        overflow = [e for e in self.entries()
                    if e.get("event") == "relay_buffer_overflow"]
        self.assertEqual(len(overflow), 1)
        self.assertEqual(dst.getvalue(), b"")  # oversized garbage not forwarded

    def test_large_valid_message_still_relayed(self):
        lg = mcp_tap.AuditLogger(self.log, "t", "metadata", KEY)
        msg = json.dumps(dict(REQ, params={"blob": "y" * (300 * 1024)})).encode() + b"\n"
        dst = io.BytesIO()
        mcp_tap.relay_stream(io.BytesIO(msg), dst, lg, "client_to_server",
                             threading.Event())
        lg.close()
        self.assertEqual(dst.getvalue(), msg)
        self.assertEqual(
            len([e for e in self.entries() if e.get("method") == "tools/call"]), 1)


if __name__ == "__main__":
    unittest.main()
