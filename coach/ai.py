"""AI fix suggestions via any OpenAI-compatible Chat Completions API (keys come from the environment only).

Resolution order (first match wins):
  1. [ai] base_url/model/api_key_env in config, or COACH_AI_API_KEY (+ COACH_AI_BASE_URL / COACH_AI_MODEL)
  2. OPENROUTER_API_KEY  -> https://openrouter.ai/api/v1 (picks a free model if none is configured)
  3. DEEPSEEK_API_KEY    -> https://api.deepseek.com
  4. OPENAI_API_KEY      -> https://api.openai.com/v1
  5. `tgpt` on PATH      -> free, no key, less reliable
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from .models import SECRET, SEVERITY_RANK, Finding

PRESETS = [
    ("OPENROUTER_API_KEY", "https://openrouter.ai/api/v1", ""),
    ("DEEPSEEK_API_KEY", "https://api.deepseek.com", "deepseek-chat"),
    ("OPENAI_API_KEY", "https://api.openai.com/v1", "gpt-4.1-mini"),
]
BATCH = 8


class AIError(Exception):
    pass


@dataclass
class Provider:
    base_url: str
    model: str
    api_key: str = ""
    kind: str = "openai"      # "openai" | "tgpt"

    def describe(self) -> str:
        if self.kind == "tgpt":
            return "tgpt (free, no API key)"
        return f"{self.model or 'auto'} via {self.base_url}"


def resolve_provider(cfg: Dict) -> Optional[Provider]:
    key_env = cfg.get("api_key_env") or ""
    key = (os.environ.get(key_env) if key_env else "") or os.environ.get("COACH_AI_API_KEY", "")
    if key:
        base = cfg.get("base_url") or os.environ.get("COACH_AI_BASE_URL") or "https://api.openai.com/v1"
        model = cfg.get("model") or os.environ.get("COACH_AI_MODEL") or ""
        return Provider(base.rstrip("/"), model, key)
    for env, base, model in PRESETS:
        if os.environ.get(env):
            return Provider((cfg.get("base_url") or base).rstrip("/"), cfg.get("model") or model, os.environ[env])
    if shutil.which("tgpt"):
        return Provider("", "", kind="tgpt")
    return None


def _post(url: str, key: str, payload: Dict, timeout: int) -> Dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST", headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {key}",
        "HTTP-Referer": "https://github.com/Rukundo-Bahati/Coach", "X-Title": "Coach"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - fixed https URL
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:300]
        if e.code in (401, 403):
            raise AIError(f"the AI provider rejected the API key ({e.code})")
        if e.code == 402:
            raise AIError("the AI account has no credit (402); use a free model or add credit")
        if e.code == 429:
            raise AIError("AI rate limit reached (429); try again later")
        raise AIError(f"AI request failed ({e.code}): {body}")
    except (urllib.error.URLError, TimeoutError) as e:
        raise AIError(f"cannot reach AI provider: {e}")


def _openrouter_free_models(timeout: int) -> List[str]:
    """Free models change often, so rank whatever is offered today (big general/coding models first)."""
    try:
        with urllib.request.urlopen("https://openrouter.ai/api/v1/models", timeout=timeout) as r:  # nosec B310 - fixed https URL
            models = json.loads(r.read()).get("data", [])
    except Exception:
        return []
    free = [m for m in models if str(m.get("id", "")).endswith(":free")]
    prefs = ("deepseek", "qwen", "coder", "llama", "gemma", "mistral", "nemotron", "gpt-oss", "glm", "kimi")

    def rank(m):
        mid = m["id"].lower()
        pref = next((i for i, p in enumerate(prefs) if p in mid), len(prefs))
        small = any(s in mid for s in ("1.7b", "nano", "mini", "lightning", "toolcall", "flint"))
        return (small, pref, -int(m.get("context_length") or 0))

    return [m["id"] for m in sorted(free, key=rank)]


def _describe(i: int, f: Finding, send_code: bool) -> str:
    parts = [f"[{i}] {f.severity} {f.category} - {f.title}", f"rule: {f.scanner}:{f.rule_id}"]
    if f.file:
        parts.append(f"location: {f.file}:{f.line}")
    if f.category == SECRET:
        parts.append("code: (hidden - contains a secret)")
    elif send_code and f.snippet:
        parts.append(f"code: {f.snippet[:240]}")
    if f.package:
        parts.append(f"package: {f.package} {f.version} (fixed in: {f.fixed_version or 'unknown'})")
    if f.message and f.message != f.title:
        parts.append(f"details: {f.message[:300]}")
    return "\n".join(parts)


SYSTEM = ("You are a senior application-security engineer. For each numbered finding give a short, concrete fix: "
          "what to change and a minimal corrected code line or command when possible. No preamble. "
          'Reply ONLY with JSON: [{"id": <number>, "fix": "<text, max 80 words>"}].')


def _parse(text: str) -> Dict[int, str]:
    m = re.search(r"\[.*\]", text, re.S)
    if not m:
        return {}
    try:
        items = json.loads(m.group(0))
    except json.JSONDecodeError:
        return {}
    out = {}
    for it in items:
        if isinstance(it, dict) and str(it.get("id", "")).isdigit() and it.get("fix"):
            out[int(it["id"])] = str(it["fix"]).strip()
    return out


def suggest_fixes(findings: List[Finding], cfg: Dict, provider: Optional[Provider] = None,
                  progress: Optional[Callable[[int, int], None]] = None) -> Provider:
    """Fill Finding.ai_fix for the most severe findings. Raises AIError with a readable message."""
    provider = provider or resolve_provider(cfg)
    if not provider:
        raise AIError("no AI provider configured. Set OPENROUTER_API_KEY (free models available), "
                      "DEEPSEEK_API_KEY, OPENAI_API_KEY or COACH_AI_API_KEY, or install tgpt.")
    timeout = int(cfg.get("timeout", 60))
    send_code = bool(cfg.get("send_code", True))
    todo = sorted([f for f in findings if not f.suppressed],
                  key=lambda f: -SEVERITY_RANK.get(f.severity, 0))[: int(cfg.get("max_findings", 25))]
    fallbacks: List[str] = []
    if provider.kind == "openai" and not provider.model and "openrouter" in provider.base_url:
        fallbacks = _openrouter_free_models(timeout)[:3]   # OpenRouter tries them in order
        provider.model = fallbacks[0] if fallbacks else "openrouter/auto"
    errors = []
    for start in range(0, len(todo), BATCH):
        batch = todo[start:start + BATCH]
        prompt = "\n\n".join(_describe(i, f, send_code) for i, f in enumerate(batch, 1))
        try:
            if provider.kind == "tgpt":
                r = subprocess.run(["tgpt", "-q", SYSTEM + "\n\n" + prompt], capture_output=True, text=True,
                                   timeout=timeout * 2)
                text = r.stdout
            else:
                payload = {"messages": [{"role": "system", "content": SYSTEM},
                                        {"role": "user", "content": prompt}], "temperature": 0.2}
                if provider.model:
                    payload["model"] = provider.model
                if len(fallbacks) > 1:
                    payload["models"] = fallbacks
                try:
                    data = _post(f"{provider.base_url}/chat/completions", provider.api_key, payload, timeout)
                except AIError as e:
                    if "429" not in str(e):
                        raise
                    time.sleep(4)   # free models are often briefly rate-limited
                    data = _post(f"{provider.base_url}/chat/completions", provider.api_key, payload, timeout)
                if data.get("error"):
                    raise AIError(str(data["error"].get("message", data["error"]))[:300])
                text = (data.get("choices") or [{}])[0].get("message", {}).get("content", "") or ""
            fixes = _parse(text)
            for i, f in enumerate(batch, 1):
                if fixes.get(i):
                    f.ai_fix = fixes[i]
            if not fixes:
                errors.append("the AI reply could not be understood")
        except AIError as e:
            errors.append(str(e))
            if "key" in str(e) or "credit" in str(e):
                break
        except (subprocess.SubprocessError, OSError) as e:
            errors.append(str(e))
        if progress:
            progress(min(start + BATCH, len(todo)), len(todo))
    if errors and not any(f.ai_fix for f in todo):
        raise AIError(errors[0])
    return provider
