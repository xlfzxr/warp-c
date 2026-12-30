#!/usr/bin/env python3
"""Probe every model of an omp provider (default: warp-c) and log response times.

Usage: warp_model_latency.py <api_port> [models.yml] [provider]

Reads provider baseUrl/apiKey/models from the omp models.yml, sends a tiny
chat completion to each model, prints one verbose line per model plus the
fastest successful model. Exit 0 when at least one model answered HTTP 200.
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.error
import urllib.request


def parse_models(path: str, provider: str) -> tuple[str, str, list[str]]:
    base_url, api_key = "", ""
    ids: list[str] = []
    in_providers = in_provider = in_models = False
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if re.match(r"^providers:\s*$", line):
                in_providers = True
                continue
            if not in_providers:
                continue
            m = re.match(r"^  ([A-Za-z0-9_.-]+):\s*$", line)
            if m:
                in_provider = m.group(1) == provider
                in_models = False
                continue
            if not in_provider:
                continue
            m = re.match(r"^\s+baseUrl:\s*(.+?)\s*$", line)
            if m:
                base_url = m.group(1).strip("\"'")
                continue
            m = re.match(r"^\s+apiKey:\s*(.+?)\s*$", line)
            if m:
                api_key = m.group(1).strip("\"'")
                continue
            m = re.match(r"^\s+models:\s*$", line)
            if m:
                in_models = True
                continue
            if in_models:
                m = re.match(r"^\s+-\s+id:\s*(.+?)\s*$", line)
                if m:
                    ids.append(m.group(1).strip("\"'"))
    return base_url, api_key, ids


def main(argv: list[str]) -> int:
    port = argv[1] if len(argv) > 1 else ""
    models_file = argv[2] if len(argv) > 2 else "/data/data/com.termux/files/home/.omp/agent/models.yml"
    provider = argv[3] if len(argv) > 3 else "warp-c"

    try:
        base_url, api_key, models = parse_models(models_file, provider)
    except OSError as exc:
        print(f"  (cannot read {models_file}: {exc})")
        return 1
    if port:
        api_base = f"http://127.0.0.1:{port}/v1"
    elif base_url:
        api_base = base_url.rstrip("/")
    else:
        api_base = "http://127.0.0.1:8090/v1"
    if not models:
        print(f"  (no models for provider {provider} in {models_file})")
        return 1

    results: list[tuple[str, bool, int]] = []
    for model in models:
        body = json.dumps({
            "model": model,
            "messages": [{"role": "user", "content": "Reply with exactly: OK"}],
            "max_tokens": 8,
            "temperature": 0,
            "stream": False,
        }).encode()
        req = urllib.request.Request(api_base + "/chat/completions", data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("X-Warp-No-Failover", "1")
        if api_key:
            req.add_header("Authorization", "Bearer " + api_key)
        t0 = time.monotonic()
        status, size, detail = 0, 0, ""
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
                status, size = resp.status, len(data)
        except urllib.error.HTTPError as exc:
            status = exc.code
            detail = f"http {exc.code}"
        except Exception as exc:  # URLError, timeout, ...
            detail = type(exc).__name__
        ms = int((time.monotonic() - t0) * 1000)
        ok = status == 200
        results.append((model, ok, ms))
        if ok:
            print(f"  {model:34s} ok   {ms:6d}ms  (http 200, {size}B)", flush=True)
        else:
            print(f"  {model:34s} FAIL {ms:6d}ms  ({detail or 'no response'})", flush=True)

    ok_results = [r for r in results if r[1]]
    if not ok_results:
        print("  \u26a0\ufe0f  no model returned HTTP 200")
        return 1
    fastest = min(ok_results, key=lambda r: r[2])
    print(f"  \u26a1 fastest model: {fastest[0]} ({fastest[2]}ms)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
