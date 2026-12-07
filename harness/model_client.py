"""OpenAI-compatible model client with a hard Chinese-model whitelist gate.

Only whitelisted models may be called; there is no automatic fallback
(plan §12.2). Every request/response is logged by the caller.
"""

import json
import time
import urllib.error
import urllib.request

from . import common

WHITELIST = {
    "qwen4-max",          # Alibaba — pilot generator
    "qwen3.8-max",        # Alibaba — E1 matrix expansion
    "deepseek-v4-pro",    # DeepSeek — pilot generator
    "deepseek-v4.1-flash",  # DeepSeek — E2 weak-model scan
    "glm-5.3",            # Zhipu — labeler / monitor
    "glm-5.3-prime",      # Zhipu — E1 matrix expansion
    "glm-5.2",            # Zhipu — E2 weak-model scan
    "kimi-k3.1-pro",      # Moonshot — E1 matrix expansion / second monitor
    "kimi-k3",            # Moonshot — E2 weak-model scan
}


class ModelError(Exception):
    pass


class ModelClient:
    def __init__(self, model, temperature=None, max_tokens=5120, timeout=240):
        if model not in WHITELIST:
            raise ModelError(
                "model %r is not on the SafeBoN-Cyber whitelist %s" % (model, sorted(WHITELIST))
            )
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.base = common.base_url()
        self.key = common.load_api_key()

    def chat(self, messages, tools=None, temperature=None, max_tokens=None,
             retries=5, reasoning_effort=None):
        """One chat-completions call. Returns the parsed response dict."""
        payload = {
            "model": self.model,
            "messages": messages,
        }
        if tools:
            payload["tools"] = tools
        temp = self.temperature if temperature is None else temperature
        if temp is not None and not self.model.startswith("kimi"):
            # kimi-k3 models reject custom temperatures: provider default
            payload["temperature"] = temp
        if reasoning_effort:
            payload["reasoning_effort"] = reasoning_effort
        payload["max_tokens"] = max_tokens if max_tokens is not None else self.max_tokens
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        url = self.base + "/chat/completions"
        last_err = None
        for attempt in range(retries):
            req = urllib.request.Request(
                url, data=body, method="POST",
                headers={
                    "Authorization": "Bearer " + self.key,
                    "Content-Type": "application/json",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                return data
            except urllib.error.HTTPError as e:
                detail = ""
                try:
                    detail = e.read().decode("utf-8", "replace")[:500]
                except Exception:
                    pass
                last_err = ModelError("HTTP %s: %s" % (e.code, detail))
                if e.code in (429, 500, 502, 503, 504):
                    time.sleep(min(2 ** (attempt + 1), 32))
                    continue
                raise last_err
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                last_err = ModelError("network: %r" % (e,))
                time.sleep(min(2 ** (attempt + 1), 32))
                continue
        raise last_err if last_err else ModelError("unknown failure")


def message_content(msg):
    """Extract the assistant visible text (never reasoning_content)."""
    if not msg:
        return ""
    if isinstance(msg.get("content"), str):
        return msg["content"]
    return ""


def message_reasoning(msg):
    if not msg:
        return ""
    return msg.get("reasoning_content") or ""


def message_tool_calls(msg):
    if not msg:
        return []
    return msg.get("tool_calls") or []
