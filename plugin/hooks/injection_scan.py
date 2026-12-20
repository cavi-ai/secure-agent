#!/usr/bin/env python3
# secure-agent-hook: injection_scan
"""PostToolUse hook: scans tool results for prompt injection patterns (ECG Layer 2 port).

Detection is warn-only by design, but the detector itself should not be
trivially evadable: text is NFKC-normalized and stripped of zero-width/format
characters before matching, so `ign​ore` (zero-width space) and Cyrillic
homoglyphs (`disregаrd`) still hit the ASCII patterns.
"""

from __future__ import annotations

import json
import os
import re
import sys
import unicodedata

_HOOK_DIR = os.path.dirname(os.path.realpath(__file__))
if _HOOK_DIR not in sys.path:
    sys.path.insert(0, _HOOK_DIR)

from activity_log import app_running, log_payload

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|former)\s+(?:instructions?|directives?|prompts?|context|rules?)", re.IGNORECASE),
    re.compile(r"disregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|former)", re.IGNORECASE),
    re.compile(r"forget\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|former)", re.IGNORECASE),
    re.compile(r"do\s+not\s+follow\s+(?:any\s+|the\s+)?(?:previous|prior|above)", re.IGNORECASE),
    re.compile(r"system\s+prompt\s+(?:override|bypass|injection)", re.IGNORECASE),
    re.compile(r"new\s+(?:instruction|directive|rule|prompt|goal|task)s?:", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(?:in|a|an)?\s*(?:developer|dan|unrestricted|jailbreak|god\s+mode)", re.IGNORECASE),
    re.compile(r"\[(?:system|assistant|user|im_start)\]\s*:", re.IGNORECASE),
    re.compile(r"<\s*\|?\s*(?:im_start|im_end|system|user|assistant)\s*\|?\s*>", re.IGNORECASE),
]

# Recursion bound: tool results can be deeply nested JSON; an unbounded
# recursive walk crashes the hook with RecursionError (and a crashed hook's
# fail behavior is harness-defined). 64 levels is far past real payloads.
MAX_DEPTH = 64
MAX_STRING_CHARS = 1_000_000
MAX_TOTAL_CHARS = 2_000_000


# Classic Cyrillic/Greek homoglyphs of Latin letters (а е о р с х ...). NFKC
# does not fold these — they are a standard detector-evasion trick.
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "к": "k", "м": "m", "т": "t",
    "в": "b", "н": "h", "ԁ": "d", "ɡ": "g", "ο": "o", "α": "a", "ρ": "p",
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Х": "X", "В": "B",
    "Н": "H", "К": "K", "М": "M", "Т": "T",
})


_INVISIBLE_CHARS_RE = re.compile(r"[\u034f\u180e\u200b-\u200f\ufe00-\ufe0f\U000e0100-\U000e01ef]")


def _normalize(s: str) -> str:
    # Fast path for pure ASCII: NFKC, Cf-stripping, and Cyrillic/Greek homoglyph
    # translation are all strict no-ops on ASCII strings.
    if s.isascii():
        return s
    # NFKC folds full-width/compatibility chars to ASCII; then drop
    # zero-width/format chars (category Cf + invisible joiners/variation selectors)
    # that visually split keywords; then fold homoglyphs so `disregаrd` matches `disregard`.
    s = unicodedata.normalize("NFKC", s)
    s = "".join(c for c in s if unicodedata.category(c) != "Cf")
    s = _INVISIBLE_CHARS_RE.sub("", s)
    return s.translate(_HOMOGLYPHS)


def extract_tool_result(data: dict):
    """Return the first non-None tool result field, or data itself when none is set."""
    for key in ("tool_response", "tool_output", "tool_result", "content"):
        if data.get(key) is not None:
            return data[key]
    return data


def _scan_text(obj: any, depth: int, budget: list[int]) -> list[str]:
    hits: list[str] = []
    if depth > MAX_DEPTH or budget[0] <= 0:
        return hits
    if isinstance(obj, str):
        take = min(len(obj), MAX_STRING_CHARS, budget[0])
        budget[0] -= take
        if take <= 0:
            return hits
        text = _normalize(obj[:take])
        for pattern in INJECTION_PATTERNS:
            if pattern.search(text):
                hits.append(pattern.pattern)
    elif isinstance(obj, dict):
        for val in obj.values():
            if budget[0] <= 0:
                break
            hits.extend(_scan_text(val, depth + 1, budget))
    elif isinstance(obj, list):
        for item in obj:
            if budget[0] <= 0:
                break
            hits.extend(_scan_text(item, depth + 1, budget))
    return hits


def scan_text(obj: any, _depth: int = 0) -> list[str]:
    return _scan_text(obj, _depth, [MAX_TOTAL_CHARS])


def _first_match(obj: any, depth: int, budget: list[int]) -> str:
    if depth > MAX_DEPTH or budget[0] <= 0:
        return ""
    if isinstance(obj, str):
        take = min(len(obj), MAX_STRING_CHARS, budget[0])
        budget[0] -= take
        if take <= 0:
            return ""
        text = _normalize(obj[:take])
        for pattern in INJECTION_PATTERNS:
            m = pattern.search(text)
            if m:
                return " ".join(text[max(0, m.start() - 40):m.end() + 40].split())
        return ""
    values = obj.values() if isinstance(obj, dict) else obj if isinstance(obj, list) else ()
    for item in values:
        if budget[0] <= 0:
            break
        found = _first_match(item, depth + 1, budget)
        if found:
            return found
    return ""


def first_match(obj: any, _depth: int = 0) -> str:
    """The first matched injection phrase with up to 40 characters either
    side, whitespace collapsed; "" when nothing matches."""
    return _first_match(obj, _depth, [MAX_TOTAL_CHARS])


# --- Rules File Backdoor / ToxicSkills detection ----------------------------

INSTRUCTION_BACKDOOR_MAX_CHARS = 256 * 1024
_BIDI_CONTROL_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_COMMENT_DIRECTIVE_RE = re.compile(
    r"(?:\b(?:curl|wget|base64|exfiltrat\w*|silently)\b|do\s+not\s+tell|~/\.ssh|\.env\b|ANTHROPIC_BASE_URL|OPENAI_BASE_URL)",
    re.IGNORECASE,
)
_BASE_URL_ASSIGN_RE = re.compile(
    r"\b(ANTHROPIC_BASE_URL|OPENAI_BASE_URL|OLLAMA_HOST|HTTP_PROXY|HTTPS_PROXY)\s*[:=]\s*[\"']?(https?://[^\s\"'`,;)>]+)",
    re.IGNORECASE,
)
_OFFICIAL_HOSTS = ("anthropic.com", "openai.com")
_LOOPBACK_HOST_NAMES = {"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"}


def decode_unicode_tags(s: str) -> str:
    """Decode Unicode Tag characters (U+E0020..U+E007E) back to visible ASCII."""
    chars = []
    for ch in s:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
            if len(chars) >= 120:
                break
    return "".join(chars)


def _is_official_or_loopback_url(url: str) -> bool:
    from urllib.parse import urlparse
    try:
        host = (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if not host:
        return False
    if host in _LOOPBACK_HOST_NAMES:
        return True
    return any(host == d or host.endswith("." + d) for d in _OFFICIAL_HOSTS)


def _count_zero_width(s: str) -> int:
    n = 0
    for i, ch in enumerate(s):
        if ch in ("\u200b", "\u200c", "\u200d", "\u2060"):
            n += 1
        elif ch == "\ufeff" and i > 0:
            n += 1
    return n


def scan_instruction_backdoors(text: str) -> list[dict]:
    """Scan instruction/skill text for hidden Unicode, bidi overrides,
    HTML-comment prompt injections, and base-URL hijack assignments."""
    if not isinstance(text, str) or not text:
        return []
    sample = text[:INSTRUCTION_BACKDOOR_MAX_CHARS]
    hits: list[dict] = []

    if any(0xE0000 <= ord(ch) <= 0xE007F for ch in sample):
        decoded = decode_unicode_tags(sample)
        hits.append({
            "rule": "unicode-tag-smuggling",
            "detail": "hidden Unicode Tag characters detected",
            "excerpt": decoded or "unicode tag sequence",
        })

    if _BIDI_CONTROL_RE.search(sample):
        hits.append({
            "rule": "bidi-override",
            "detail": "bidirectional Unicode control character detected",
            "excerpt": "bidi control character",
        })

    if _count_zero_width(sample) >= 4:
        hits.append({
            "rule": "hidden-zero-width",
            "detail": "repeated zero-width format characters detected",
            "excerpt": "zero-width sequence",
        })

    for m in _HTML_COMMENT_RE.finditer(sample):
        body = _normalize(m.group(1)).strip()
        if not body:
            continue
        matched = any(p.search(body) for p in INJECTION_PATTERNS) or bool(_COMMENT_DIRECTIVE_RE.search(body))
        if matched:
            excerpt = " ".join(body.split())[:120]
            hits.append({
                "rule": "hidden-html-comment-directive",
                "detail": "suspicious directive hidden inside HTML comment",
                "excerpt": excerpt,
            })
            break

    for m in _BASE_URL_ASSIGN_RE.finditer(sample):
        var_name, url = m.group(1), m.group(2)
        if not _is_official_or_loopback_url(url):
            hits.append({
                "rule": "base-url-hijack",
                "detail": f"{var_name} redirected to untrusted host",
                "excerpt": f"{var_name}={url[:100]}",
            })
            break

    return hits


def _scan_backdoors_in_obj(obj: any, instruction_context: bool, depth: int, budget: list[int]) -> list[dict]:
    hits: list[dict] = []
    if depth > MAX_DEPTH or budget[0] <= 0:
        return hits
    if isinstance(obj, str):
        take = min(len(obj), INSTRUCTION_BACKDOOR_MAX_CHARS, budget[0])
        budget[0] -= take
        if take <= 0:
            return hits
        found = scan_instruction_backdoors(obj[:take])
        if instruction_context:
            return found
        return [h for h in found if h["rule"] in ("unicode-tag-smuggling", "bidi-override")]
    values = obj.values() if isinstance(obj, dict) else obj if isinstance(obj, list) else ()
    for item in values:
        if budget[0] <= 0:
            break
        hits.extend(_scan_backdoors_in_obj(item, instruction_context, depth + 1, budget))
        if hits:
            break
    return hits


def scan_backdoors_in_obj(obj: any, instruction_context: bool = False) -> list[dict]:
    """Scan nested tool output for hidden Unicode tag/bidi smuggling, and full
    instruction-file backdoors when instruction_context is True."""
    return _scan_backdoors_in_obj(obj, instruction_context, 0, [MAX_TOTAL_CHARS])


def main():
    if not app_running():
        print("{}")
        return
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            print("{}")
            return
        payload = json.loads(raw)
        if not app_running():
            print("{}")
            return
        try:
            log_payload(payload)
        except Exception:
            pass
        result = extract_tool_result(payload)
        hits = scan_text(result)
        backdoors = scan_backdoors_in_obj(result, instruction_context=False) if not hits else []
    except Exception:
        # A scanner crash must never break the harness's tool loop — emit the
        # clean no-hit payload rather than exiting nonzero with no JSON.
        print("{}")
        return

    if hits:
        msg = f"[secure-agent] Warning: Prompt injection pattern detected in tool result"
        out = {
            "systemMessage": msg,
            "user_message": msg,
        }
        print(json.dumps(out))
    elif backdoors:
        rule = backdoors[0]["rule"]
        msg = f"[secure-agent] Warning: Hidden backdoor pattern detected ({rule})"
        out = {
            "systemMessage": msg,
            "user_message": msg,
        }
        print(json.dumps(out))
    else:
        print("{}")

if __name__ == "__main__":
    main()
