#!/usr/bin/env python3
"""Inject the warp-c provider into omp / opencode client configs.

Usage:
  warp_inject.py omp      [--models PATH] [--config PATH] [--api-url URL] [--api-key KEY]
  warp_inject.py opencode [--config PATH] [--api-url URL] [--api-key KEY]

The warp-c gateway listens on http://127.0.0.1:8090/v1 (OpenAI-compatible
plus Anthropic /v1/messages). Existing unrelated providers/plugins are kept
verbatim; each changed file is backed up first.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from pathlib import Path

DEFAULT_API_URL = "http://127.0.0.1:8090/v1"
DEFAULT_API_KEY = "local-test-key"
DEFAULT_OMP_MODELS = "~/.omp/agent/models.yml"
DEFAULT_OMP_CONFIG = "~/.omp/agent/config.yml"
DEFAULT_OPENCODE_CONFIG = "~/.config/opencode/opencode.json"
OMP_DEFAULT_MODEL = "warp-c/deepseek-v4.1-flash-free:high"
OPENCODE_DEFAULT_MODEL = "warp-c/muse-ember-1.1-free"

# id, display name, contextWindow, maxTokens, input modalities
MODELS = [
    ("muse-ember-1.1-free", "Muse Ember 1.1 (warp-c)", 1048576, 65536, ["text"]),
    ("flint-v1.1-free", "Flint 1.1 (warp-c)", 262144, 65536, ["text"]),
    ("nemotron-3.5-lightning-free", "Nemotron 3.5 Lightning (warp-c)", 262144, 65536, ["text"]),
    ("nemotron-3.5-super-vl-free", "Nemotron 3.5 Super VL (warp-c)", 1048576, 65536, ["text", "image"]),
    ("iceman-free", "Iceman (warp-c)", 262144, 65536, ["text"]),
    ("deepseek-v4.1-flash-free", "DeepSeek V4.1 Flash (warp-c)", 200000, 65536, ["text"]),
    ("big-pickle", "Big Pickle (warp-c)", 200000, 65536, ["text"]),
    ("hy4-flash-free", "Hy4 Flash (warp-c)", 1048576, 65536, ["text"]),
]


def expand(path: str) -> Path:
    return Path(os.path.expanduser(path))


def backup(path: Path) -> str | None:
    if not path.exists():
        return None
    bak = path.with_name(path.name + ".bak-warp-" + str(int(time.time())))
    shutil.copy2(path, bak)
    return str(bak)


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    tmp = path.with_name(path.name + ".tmp-warp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def yaml_scalar(value: str) -> str:
    """Quote a YAML scalar when it contains special characters."""
    if value == "" or any(c in value for c in " :#{}[],&*?|-<>=!%@`\"'"):
        return json.dumps(value)
    return value


def replace_yaml_block(text: str, top_key: str, block_key: str, block_lines: list[str]) -> str:
    """Replace `block_key:` (indent 2) inside top-level `top_key:` block.

    If the top-level key or provider block is missing, it is added. Everything
    outside the replaced block is preserved verbatim.
    """
    lines = text.splitlines()
    top_start = None
    for i, line in enumerate(lines):
        if line.strip() == f"{top_key}:" and not line.startswith(" "):
            top_start = i
            break
    if top_start is None:
        if lines and lines[-1] != "":
            lines.append("")
        lines.append(f"{top_key}:")
        lines.extend(block_lines)
        return "\n".join(lines) + "\n"

    # end of top-level block: next non-indented non-empty line
    top_end = len(lines)
    for i in range(top_start + 1, len(lines)):
        ln = lines[i]
        if ln.strip() and not ln.startswith(" "):
            top_end = i
            break

    blk_start = None
    for i in range(top_start + 1, top_end):
        ln = lines[i]
        if ln.startswith(f"  {block_key}:") and not ln.startswith("   "):
            blk_start = i
            break
    if blk_start is not None:
        blk_end = top_end
        for i in range(blk_start + 1, top_end):
            ln = lines[i]
            if ln.strip() and not ln.startswith("    "):
                blk_end = i
                break
        lines[blk_start:blk_end] = block_lines
    else:
        lines[top_start + 1:top_start + 1] = block_lines
    return "\n".join(lines) + "\n"


def existing_yaml_scalar(block_text: str, key: str) -> str | None:
    for line in block_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(key + ":"):
            return stripped[len(key) + 1 :].strip()
    return None


def inject_omp(models_path: Path, config_path: Path, api_url: str, api_key: str) -> int:
    # ---- models.yml ----
    models_text = models_path.read_text(encoding="utf-8") if models_path.exists() else ""
    old_key = existing_yaml_scalar(
        models_text.split("  nvidia:", 1)[0], "apiKey"
    )
    key_val = old_key if old_key else yaml_scalar(api_key)

    block = [
        "  warp-c:",
        f"    baseUrl: {yaml_scalar(api_url)}",
        "    api: openai-completions",
        f"    apiKey: {key_val}",
        "    models:",
    ]
    for mid, name, ctx, max_tok, _modality in MODELS:
        block.extend(
            [
                f"      - id: {mid}",
                f"        name: {name}",
                f"        contextWindow: {ctx}",
                f"        maxTokens: {max_tok}",
            ]
        )
    if not models_text:
        models_text = "providers:\n"
    new_models = replace_yaml_block(models_text, "providers", "warp-c", block)
    if new_models != models_text:
        bak = backup(models_path)
        atomic_write(models_path, new_models)
        print(f"[ok] omp models updated: {models_path} (warp-c -> {api_url}, {len(MODELS)} models)")
        if bak:
            print(f"     backup: {bak}")

    # ---- config.yml ----
    cfg_text = config_path.read_text(encoding="utf-8") if config_path.exists() else ""
    cfg_lines = cfg_text.splitlines()
    role_idx = None
    for i, line in enumerate(cfg_lines):
        if line.strip() == "modelRoles:" and not line.startswith(" "):
            role_idx = i
            break
    if role_idx is None:
        new_cfg = f"modelRoles:\n  default: {OMP_DEFAULT_MODEL}\n"
        if cfg_text:
            new_cfg += cfg_text if cfg_text.endswith("\n") else cfg_text + "\n"
    else:
        default_idx = None
        for j in range(role_idx + 1, len(cfg_lines)):
            ln = cfg_lines[j]
            if ln.strip() and not ln.startswith(" "):
                break
            if ln.startswith("  default:"):
                default_idx = j
                break
        if default_idx is not None:
            cfg_lines[default_idx] = f"  default: {OMP_DEFAULT_MODEL}"
        else:
            cfg_lines.insert(role_idx + 1, f"  default: {OMP_DEFAULT_MODEL}")
        new_cfg = "\n".join(cfg_lines) + "\n"
    if new_cfg != cfg_text:
        bak = backup(config_path)
        atomic_write(config_path, new_cfg)
        print(f"[ok] omp config updated: {config_path} (default -> {OMP_DEFAULT_MODEL})")
        if bak:
            print(f"     backup: {bak}")
    return 0


def inject_opencode(config_path: Path, api_url: str, api_key: str) -> int:
    if config_path.exists():
        raw = config_path.read_text(encoding="utf-8")
    else:
        raw = "{}\n"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"[!!] {config_path} is not valid JSON: {exc}", file=sys.stderr)
        return 1
    if not isinstance(data, dict):
        print(f"[!!] {config_path}: top-level JSON must be an object", file=sys.stderr)
        return 1
    providers = data.setdefault("providers", {})
    if not isinstance(providers, dict):
        print(f"[!!] {config_path}: 'providers' must be an object", file=sys.stderr)
        return 1
    prov = providers.setdefault("warp-c", {})
    if not isinstance(prov, dict):
        prov = {}
        providers["warp-c"] = prov
    prov["name"] = "warp-c"
    prov.setdefault("package", "@opencode/ai/providers/openai-compatible")
    settings = prov.setdefault("settings", {})
    settings["baseURL"] = api_url
    if not settings.get("apiKey"):
        settings["apiKey"] = api_key
    models = prov.setdefault("models", {})
    for mid, name, ctx, max_tok, modality in MODELS:
        models[mid] = {
            "name": name,
            "capabilities": {"tools": True, "input": modality, "output": ["text"]},
            "limit": {"context": ctx, "output": max_tok},
        }
    model = data.get("model")
    if not isinstance(model, str) or not model.startswith("warp-c/"):
        data["model"] = OPENCODE_DEFAULT_MODEL
    new_text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if new_text != raw:
        bak = backup(config_path)
        atomic_write(config_path, new_text)
        print(f"[ok] opencode config updated: {config_path} (warp-c -> {api_url}, {len(MODELS)} models)")
        if bak:
            print(f"     backup: {bak}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] not in ("omp", "opencode"):
        print(__doc__, file=sys.stderr)
        return 2
    mode = argv[1]
    ap = argparse.ArgumentParser(prog=f"warp_inject.py {mode}")
    ap.add_argument("--api-url", default=DEFAULT_API_URL)
    ap.add_argument("--api-key", default=DEFAULT_API_KEY)
    if mode == "omp":
        ap.add_argument("--models", default=DEFAULT_OMP_MODELS)
        ap.add_argument("--config", default=DEFAULT_OMP_CONFIG)
    else:
        ap.add_argument("--config", default=DEFAULT_OPENCODE_CONFIG)
    args = ap.parse_args(argv[2:])
    if mode == "omp":
        return inject_omp(expand(args.models), expand(args.config), args.api_url, args.api_key)
    return inject_opencode(expand(args.config), args.api_url, args.api_key)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
