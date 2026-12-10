# -*- coding: utf-8 -*-
"""End-to-end smoke test for the NativeHost <-> Agent pipe and analyzer."""
from __future__ import annotations

import json
import os
import queue
import shutil
import struct
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
DATA = ROOT / "tests" / "ipc-data"
FIXTURE = ROOT / "tests" / "fixtures" / "high-risk-demo.cmd"

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass


def frame(obj: dict) -> bytes:
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    return struct.pack("<I", len(data)) + data


def read_frame(stream):
    header = stream.read(4)
    if len(header) < 4:
        return None
    length = struct.unpack("<I", header)[0]
    if length <= 0 or length > 1024 * 1024:
        raise RuntimeError("bad frame length")
    body = stream.read(length)
    if len(body) < length:
        return None
    return json.loads(body.decode("utf-8"))


def main() -> int:
    if not (DIST / "DlGuard.Agent.exe").exists():
        print("run build.ps1 first", file=sys.stderr)
        return 2
    if DATA.exists():
        shutil.rmtree(DATA)
    DATA.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["DLGUARD_DATA_DIR"] = str(DATA)
    # The harness may run inside a sandbox that isolates named pipes.
    # The production path is still the named pipe; this opt-in uses the
    # loopback fallback so the message path can be exercised anywhere.
    env["DLGUARD_IPC_TCP"] = "1"

    agent = subprocess.Popen(
        [str(DIST / "DlGuard.Agent.exe"), "--headless"],
        cwd=str(DIST), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(1.3)
    host = subprocess.Popen(
        [str(DIST / "DlGuard.NativeHost.exe")],
        cwd=str(DIST), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, bufsize=0,
    )
    outgoing = queue.Queue()

    def receiver():
        try:
            while True:
                msg = read_frame(host.stdout)
                if msg is None:
                    break
                outgoing.put(msg)
        except Exception as exc:  # noqa: BLE001
            outgoing.put({"type": "reader.error", "error": str(exc)})

    threading.Thread(target=receiver, daemon=True).start()

    def send(kind, payload=None, source=None):
        envelope = {
            "v": 1,
            "id": uuid.uuid4().hex,
            "type": kind,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "seq": 1,
            "source": source or {"browser": "test", "profile": "default", "downloadId": 1},
            "payload": payload or {},
        }
        host.stdin.write(frame(envelope))
        host.stdin.flush()

    try:
        send("hello")
        hello = outgoing.get(timeout=5)
        print("hello:", hello.get("type"))
        assert hello.get("type") == "hello.ack", hello

        path = str(FIXTURE)
        size = FIXTURE.stat().st_size
        send(
            "download.created",
            {
                "url": "https://local.test/high-risk-demo.cmd",
                "finalUrl": "https://local.test/high-risk-demo.cmd",
                "filename": path,
                "mime": "application/octet-stream",
                "totalBytes": size,
                "bytesReceived": size,
                "state": "complete",
            },
        )

        record_id = ""
        verdict = None
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                msg = outgoing.get(timeout=0.7)
            except queue.Empty:
                continue
            print("message:", msg.get("type"), (msg.get("payload") or {}).get("level", ""))
            if msg.get("type") == "download.ack":
                record_id = (msg.get("payload") or {}).get("recordId", "")
            if msg.get("type") == "verdict.push":
                verdict = msg.get("payload") or {}
                if verdict.get("level") == "high":
                    break
        assert record_id, "no download.ack / record id"
        assert verdict is not None, "no verdict.push"
        assert verdict.get("level") == "high", verdict

        records = None
        for _ in range(20):
            try:
                records = json.loads((DATA / "data" / "records.json").read_text(encoding="utf-8-sig"))
                if records:
                    break
            except Exception:
                time.sleep(0.1)
        assert records, "record store empty"
        assert any(r.get("Id") == record_id or r.get("id") == record_id for r in records), "record not persisted"
        print("IPC OK:", record_id, verdict.get("level"), verdict.get("reasons"))
        return 0
    finally:
        try:
            host.stdin.close()
        except Exception:
            pass
        host.terminate()
        agent.terminate()
        time.sleep(0.3)


if __name__ == "__main__":
    raise SystemExit(main())
