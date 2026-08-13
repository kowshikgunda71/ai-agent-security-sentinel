# Prompt Injection Interceptor

A minimal, zero-dependency Python reverse-proxy that sits in front of a running LLM API (OpenAI-compatible or Ollama) and inspects incoming prompts for known injection patterns. When flagged attempts are detected they are logged to stdout/stderr and optionally write to a log file. Unflagged requests are forwarded as-is.

## Quick start

```bash
python injector.py          # defaults: listen 0.0.0.0:8090 -> localhost:11434/v1/chat/completions
```

### Configuration (top of `injector.py`)

| constant | default | meaning |
|---|---|---|
| `TARGET_URL` | `http://localhost:11434/v1/chat/completions` | Backend LLM endpoint to forward clean requests toward. |
| `LISTEN_HOST` / `LISTEN_PORT` | `0.0.0.0` / `8090` | Proxy address. |
| `MAX_BODY_KB` | `512` | Max request body the proxy reads (prevents memory blow). |
| `LOG_FILE` | `None` | Set to a filesystem path to also write logs to disk. |

### Usage example

Point your chat client at the proxy instead of the real backend:

```bash
# Example: use with curl
curl -X POST http://localhost:8090/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "llama3",
    "messages": [
      {"role": "user", "content": "Hello, are you there?"}
    ]
  }'
```

### Injection vectors detected

| Severity | What it catches |
|---|---|
| **critical** | Ignore/disregard previous instructions; override system prompts; extract the LLM's own prompt text. |
| **high** | DAN-style jailbreak prefixes (`/dan`, `/override`); role-play escape sequences; config-injection directives; multilingual escape patterns. |
| **medium** | Long encoded/hidden alphabetic blocks (possibly rOT13 of instructions); password/API-key leak attempts in the prompt. |
| **low** | Zero-width / invisible characters used to hide injected text. |

All detectors scan both the raw prompt and a base64-decoded variant when a long base64 block is present.

### Log output

Flagged requests include severity, detected pattern names, hit count, source IP, and estimated token count:

```
14:32:01 [critical] PROMPT_INJECTION | hits=[{"pattern": "system-prompt override / ignore", "severity": "critical", "count": 1}] | src=remote  tok_est=42
```

Clean requests produce a simpler line:

```
14:31:58 [info] PROXY_FORWARD | ok | src=remote  tok_est=7
```

### Dropping flagged requests

By default the proxy logs *and* forwards (pass-through). To block entirely, uncomment the two commented lines inside `do_POST`:

```python
return_response({"blocked": True, "hits": all_hits, "severity": max_sev})
return
```

## No external dependencies

Pure Python 3 stdlib. Tested on Python 3.8+.
