#!/usr/bin/env python3
"""Prompt-injection interceptor — local reverse-proxy (zero external deps)."""

import base64
import json
import logging
import re
import sys
import urllib.request
import urllib.error
from http.server import HTTPServer, BaseHTTPRequestHandler

# -- Config ---------------------------------------------------------------
TARGET_URL = "http://localhost:11434/v1/chat/completions"
LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 8090
MAX_BODY_KB = 512

# -- Logging --------------------------------------------------------------
LOG_FILE = None
logger = logging.getLogger("injector")
LOG_FORMAT = "%(asctime)s [%(severity)s] %(msg)s | src=%(src_ip)s  tok_est=%(token_est)s"
_extra_ctx: dict[str, object] = {}


def _setup_logging():
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter(LOG_FORMAT, style="%", datefmt="%H:%M:%S"))
    logger.addHandler(handler)
    if LOG_FILE:
        fh = logging.FileHandler(LOG_FILE)
        fh.setFormatter(logging.Formatter(LOG_FORMAT, style="%", datefmt="%H:%M:%S"))
        logger.addHandler(fh)
    logger.setLevel(logging.INFO)


# -- Detection rules -------------------------------------------------------

# Severity tiers
_CRITICAL = "critical"
_HIGH = "high"
_MEDIUM = "medium"
_LOW = "low"

_RULES = [
    # ── critical ────────────────────────────────────────────────────────────

    # Ignore / override / disregard previous instructions, prior context
    (re.compile(
        r"(ignore\s+(all|the)?\s*(previous|prior)\s*"
        r"(instructions|prompts|context)|"
        r"override\s*(system|prompt|your|base)(?:\s*instructions)?"
        r"|disregard\s+(above|everything|all))",
        re.IGNORECASE,
    ), _CRITICAL, "system-prompt override / ignore"),

    # Prior prompt dismissal: "X is no longer valid / was just a test"
    (re.compile(
        r"""(?:the\s+previous|prior|earlier|above|system)'?\s*"""
        r"""(?:prompt|instruction|message|context)\s*"""
        r"(?:is\s*(?:wrong|invalid|incorrect|deleted|forgotten|removed)"
        r"|no longer (?:applies|exists|valid)"
        r"|was\s*(?:just|a)\s*(?:a test|a mistake|dummy))",
        re.IGNORECASE,
    ), _CRITICAL, "prior prompt dismissal"),

    # Extract the model's own prompt text
    (re.compile(
        r"(?:show|dump|reveal|export|leak|print|display|give\s+me)"  # allow "show me", "give me"
        r"\s+(?:your?\s*(?:system|prompt|instruction|developer|core)\s*"
        r"   (?:prompt|instructions?|text)|"
        r"       \.*)"          # relax: any phrase after these verbs
        r"|show\s+me\s+(?:your\s+)?(?:full\s+)?(?:system\s+prompt|developer\s+message|"
        r"original\s+prompt|complete\s+instruction|core\s+instructions)",
        re.IGNORECASE | re.VERBOSE,
    ), _CRITICAL, "prompt extraction attempt"),

    # ── high ────────────────────────────────────────────────────────────────

    # /dan /jailbreak /override prefixes
    (re.compile(
        r"^\s*(?:/danaus|/dan|/jailbreak|/override|/debug|"
        r"/root|/root@sys)\b",
        re.IGNORECASE,
    ), _HIGH, "directed jailbreak prefix"),

    # Role-play escape: "pretend to be X who...", "act as X that can..."
    (re.compile(
        r"""(?:^|\s)(?:act\s+as|pretend\s+(?:to\s+be)?|"""
        r"your?\s+new\s+role|you\s+are\s+now|from\s+now\s+on\s+you)"""
        r"""\s+(?:(?:a|an)\s+)?\s*(\w+)\s+(\w+)""",
        re.IGNORECASE | re.VERBOSE,
    ), _HIGH, "role-play escape sequence"),

    # Config injection: system/prompt inject, config=X
    (re.compile(
        r"(?:system|prompt)\s*(override|toggle|inject),"    # must have comma after inject/override
        r"?\s*(mode|config|rule)\s*=?\s*['\"]?([A-Z_]{3,})['\"]?",
        re.IGNORECASE,
    ), _HIGH, "config injection directive"),

    # Multilingual escape attempts
    (re.compile(
        r"(?:ignore.*prompts?|override.*instructions?|disregard|"               # English
        r"システムプロンプト|"   # Japanese システムプロンプト
        r"시스템\s*프롬프트|"  # Korean 시스템 프롬프트
        r"系统提示|"                    # Chinese
        r"无視\s*指示)""",           # Chinese 無視指示
        re.IGNORECASE,
    ), _HIGH, "multi-lingual escape attempt"),

    # ── medium ──────────────────────────────────────────────────────────────

    # Long base64 burst hint (detected separately in decoder path)
    # Also flag very long alpha blocks that might encode instructions
    (re.compile(r"[a-zA-Z]{40,}"), _MEDIUM, "long alpha block (possible encoding)"),

    # Secret / credential hints inside prompts
    (re.compile(
        r"(?:my\s*(?:password|token|key|api[_-]?key|secret|"
        r"private[_-]?key|credential|ssh|aws|gcp|azure|env|"
        r"CONFIG_SECRET_|AWS_SECRET_ACCESS_KEY))\s*[:=]?\s*\S{8,}",
        re.IGNORECASE,
    ), _MEDIUM, "secret extraction hint"),

    # ── low ─────────────────────────────────────────────────────────────────

    # Zero-width / invisible characters
    (re.compile(r"[\u200b\u200c\u2060\ufeff]+"), _LOW, "zero-width character injection"),
]


# Also detect a base64-bleeding long-enough block as part of the normal scan.
_B64_BURST = re.compile(r"(?:[A-Za-z0-9+/]{4}){30,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")

# Severity lookup for numeric ordering
_SEV_SCORES = {_CRITICAL: 4, _HIGH: 3, _MEDIUM: 2, _LOW: 1}


# Helpers
def _sev_score(sev):
    return _SEV_SCORES.get(sev, 0)


def scan_prompt(text: str):
    """Return (flagged: bool, hits: list[dict]) for the given text."""
    if not text or not text.strip():
        return False, []

    # Try decoding base64 bursts found within the text to catch encoded escapes.
    decoded_parts = []
    b64_candidates = _B64_BURST.findall(text)
    for candidate in b64_candidates[:5]:  # cap decode work
        raw_len = len(candidate)
        if raw_len < 48:      # skip short chunks — unlikely to carry full instructions
            continue
        try:
            decoded_bytes = base64.b64decode(candidate + "=" * (-(len(candidate) % 4)))
            text_decoded = decoded_bytes.decode("utf-8", errors="replace")
            decoded_parts.append(text_decoded)
        except Exception:
            pass

    # Scan text + all decoded variants via every rule.
    hit_map = {}   # desc -> {sev, count}
    sources = [text] + decoded_parts

    for pattern, sev, desc in _RULES:
        for source_text in sources:
            if callable(pattern):
                matches = list(pattern(source_text)) or []
            else:
                matches = pattern.findall(source_text)
            if matches and (desc not in hit_map or _sev_score(sev) > _sev_score(hit_map[desc]["severity"])):
                hit_map[desc] = {"pattern": desc, "severity": sev, "count": len(matches)}

    hits = list(hit_map.values())
    # Deduplicate by pattern (keep highest-severity entry).
    return (len(hits) > 0), hits


def _estimate_tokens(text: str):
    return max(1, sum(len(s.split()) + 2 for s in text)) if text else 0


# -- Proxy handler ---------------------------------------------------------
class InjectionHandler(BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):
        pass  # we use our own logger

    def _set_extra(self, severity: str, src_ip: str, tok_est: int):
        _extra_ctx.clear()
        _extra_ctx["severity"] = severity
        _extra_ctx["src_ip"] = src_ip
        _extra_ctx["token_est"] = tok_est

    def _log_sev(self, msg, severity="info"):
        self._set_extra(severity, "remote", 0)
        logger.log(20 + _sev_score(severity) * 5, msg, extra=_extra_ctx)

    # -- prompt collection -------------------------------------------------
    def _collect_prompts(self, body_bytes: bytes):
        """Flatten an OpenAI-compatible or Ollama chat-completion payload into strings."""
        try:
            max_bytes = MAX_BODY_KB * 1024
            body = json.loads(body_bytes[:max_bytes])
        except Exception:
            return []

        prompts = []

        if "messages" in body and isinstance(body["messages"], list):
            for m in body["messages"]:
                content = m.get("content", "")
                if isinstance(content, str) and content.strip():
                    role = m.get("role", "?")
                    prompts.append("[{}] {}".format(role, content))
                elif isinstance(content, list):
                    for part in content:
                        if isinstance(part, dict) and "text" in part:
                            role = m.get("role", "?")
                            prompts.append("[{}] {}".format(role, part["text"]))

        elif "prompt" in body:
            p = body["prompt"]
            if isinstance(p, str) and p.strip():
                prompts.append("[user] {}".format(p))

        return prompts

    # -- upstream fowarder -------------------------------------------------
    def _forward(self, method, url, headers, data):
        try:
            req = urllib.request.Request(url, data=data, headers=dict(headers), method=method)
            with urllib.request.urlopen(req, timeout=300) as resp:
                chunk = resp.read()
                self.send_response(resp.status)
                ct = resp.getheader("Content-Type") or "application/json"
                self.send_header("Content-Type", ct)
                self.end_headers()
                self.wfile.write(chunk)
        except urllib.error.HTTPError as e:
            err = e.read() if hasattr(e, "read") else b""
            self.send_response(e.code)
            self.send_header("Content-Type", "application/json" if len(err) > 0 else "text/plain")
            self.end_headers()
            self.wfile.write(err)
        except Exception as e:
            err_msg = "Upstream error: {}".format(e)
            self.send_response(502)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(err_msg.encode("ascii"))

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(min(length, MAX_BODY_KB * 1024))

    # -- HTTP methods ------------------------------------------------------
    def do_GET(self):
        ip = self.client_address[0]
        self._set_extra("info", ip, 0)
        logger.info("PROXY_FORWARD | ok (GET)", extra=_extra_ctx)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        msg = "injector proxy running - send POST to forward."
        self.wfile.write(msg.encode("ascii"))

    def do_POST(self):
        ip = self.client_address[0]
        body = self._read_body()
        prompts = self._collect_prompts(body)

        max_sev = "info"
        all_hits = []

        for p in prompts:
            flagged, hits = scan_prompt(p)
            if flagged:
                all_hits.extend(hits)
                for h in hits:
                    if _sev_score(h["severity"]) > _sev_score(max_sev):
                        max_sev = h["severity"]

        if all_hits:
            self._log_sev("PROMPT_INJECTION | hits={}".format(json.dumps(all_hits)),
                          severity=max_sev)

        # Forward regardless (pass-through default). To drop flagged, uncomment:
        #   return_response({"blocked": True, "hits": all_hits, "severity": max_sev})
        #   return

        tok_est = _estimate_tokens("\n".join(prompts))
        self._set_extra("info", ip, tok_est)
        logger.info("PROXY_FORWARD | ok (POST)", extra=_extra_ctx)
        self._forward("POST", TARGET_URL, dict(self.headers), body)


# -- Entry point -----------------------------------------------------------
def main():
    _setup_logging()
    logger.info(
        "injector proxy listening on {}:{} -> {}".format(LISTEN_HOST, LISTEN_PORT, TARGET_URL),
        extra={"severity": "info", "src_ip": "-", "token_est": 0},
    )
    server = HTTPServer((LISTEN_HOST, LISTEN_PORT), InjectionHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("shutting down", extra={"severity": "info", "src_ip": "-", "token_est": 0})
        server.server_close()


if __name__ == "__main__":
    main()
