#!/usr/bin/env python3
# secure-agent-hook: guard_rules
"""Pure shell tokenization, wrapper stripping, and verdict primitives for secret_guard."""

from __future__ import annotations

import os
import shlex
from typing import NamedTuple

# Wrappers to strip before reading the real command word.
# NOTE: xargs is deliberately NOT here — it is an executor whose target arrives
# via stdin (`echo ~/.zshrc | xargs rm`); stripping it would hide the bypass.
# It gets explicit handling in evaluate_command.
WRAPPERS = {
    "sudo", "env", "command", "nohup", "time", "nice", "builtin",
    "exec", "doas", "stdbuf", "caffeinate", "script",
}

# Shells whose `-c "..."` payload is a whole new command line. Without
# recursing into it, `zsh -c "security dump-keychain"` bypasses every check
# above, including the keychain total-ban. Expanded in segments(), depth-capped.
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash"}

_WRAPPER_VALUE_OPTS = {
    "sudo": {
        "u", "g", "C", "D", "h", "p", "r", "t", "T", "U", "R",
        "--user", "--group", "--close-from", "--chdir", "--host", "--prompt",
        "--role", "--type", "--command-timeout", "--other-user", "--chroot",
    },
    "env": {
        "u", "C", "S", "P",
        "--unset", "--chdir", "--split-string", "--argv0",
        "--block-signal", "--default-signal", "--ignore-signal",
    },
    "nice": {"n", "--adjustment"},
    "exec": {"a"},
    "doas": {"u", "C"},
    "stdbuf": {"i", "o", "e", "--input", "--output", "--error"},
    "caffeinate": {"t", "w"},
    "script": {"F", "t"},
}


class Verdict(NamedTuple):
    """A guard decision with no effects attached. ``touched`` is the permitted
    traffic that still went near a guarded surface — reading an rc file,
    listing the keychain dir. Logging only denials would make the log answer
    "what did I stop" when the question after an incident is "who went near this".
    """
    kind: str
    rule: str = ""
    user_msg: str = ""
    agent_msg: str = ""
    broker: bool = False
    touched: tuple = ()
    untrusted: dict | None = None
    subject: str = ""
    reason: str = ""


ALLOW_VERDICT = Verdict("allow")

# Returned by a rule to skip the remaining rules for the current segment.
SKIP_SEGMENT = Verdict("skip-segment")


def denied(rule: str, user_msg: str, agent_msg: str) -> Verdict:
    return Verdict("deny", rule, user_msg, agent_msg)


class SegmentContext(NamedTuple):
    """One shell segment as a command rule sees it. ``command`` is the whole
    command line; ``pattern_deadline`` and ``touched`` are shared by every segment."""
    argv: list
    raw: str
    pipeline: tuple
    name: str
    command: str
    pattern_deadline: float
    touched: list


def split_segments(command: str) -> list:
    """Split on unquoted shell operators, retaining the one after each segment."""
    parts, buf = [], []
    quote = None
    i = 0
    while i < len(command):
        c = command[i]
        if c == "\\" and quote != "'" and i + 1 < len(command):
            if command[i + 1] != "\n":
                buf.extend(command[i:i + 2])
            i += 2
            continue
        if quote:
            buf.append(c)
            if c == quote:
                quote = None
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            buf.append(c)
            i += 1
            continue
        if c == "#" and (not buf or buf[-1].isspace()):
            end = command.find("\n", i)
            i = end if end != -1 else len(command)
            continue
        if c == "|" and buf and buf[-1] == ">":
            buf.append(c)
            i += 1
            continue
        if c in "|;\n&":
            pair = command[i:i + 2]
            operator = pair if pair in ("&&", "||", "|&") else c
            parts.append(("".join(buf), operator))
            buf = []
            i += len(operator)
            continue
        buf.append(c)
        i += 1
    parts.append(("".join(buf), ""))
    return parts


def _extract_subshells(command: str) -> list[str]:
    """Extract unquoted/double-quoted $(...), <(...), >(...), and `...` bodies."""
    out: list[str] = []
    quote: str | None = None
    i = 0
    n = len(command)
    while i < n:
        c = command[i]
        if c == "\\" and quote != "'" and i + 1 < n:
            i += 2
            continue
        if quote == "'":
            if c == "'":
                quote = None
            i += 1
            continue
        if c == '"' and quote in (None, '"'):
            quote = None if quote == '"' else '"'
            i += 1
            continue
        if c == "'" and quote is None:
            quote = "'"
            i += 1
            continue
        if c == "`":
            end = i + 1
            while end < n:
                if command[end] == "\\" and end + 1 < n:
                    end += 2
                    continue
                if command[end] == "`":
                    break
                end += 1
            if end < n:
                body = command[i + 1:end]
                if body:
                    out.append(body)
                i = end + 1
                continue
        if c in ("$", "<", ">") and i + 1 < n and command[i + 1] == "(":
            start = i + 2
            depth = 1
            j = start
            inner_quote: str | None = None
            while j < n and depth > 0:
                ch = command[j]
                if ch == "\\" and inner_quote != "'" and j + 1 < n:
                    j += 2
                    continue
                if inner_quote:
                    if ch == inner_quote:
                        inner_quote = None
                elif ch in ("'", '"'):
                    inner_quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if depth == 0:
                body = command[start:j]
                if body:
                    out.append(body)
                    out.extend(_extract_subshells(body))
                i = j + 1
                continue
        i += 1
    return out


def _strip_wrappers(argv: list) -> list:
    tokens = list(argv)
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if "=" in token and not token.startswith("-") and "/" not in token.split("=", 1)[0]:
            i += 1
            continue
        wname = os.path.basename(token)
        if wname not in WRAPPERS:
            return tokens[i:]
        vopts = _WRAPPER_VALUE_OPTS.get(wname, set())
        i += 1
        while i < len(tokens):
            opt = tokens[i]
            if opt == "--":
                i += 1
                break
            if not opt.startswith("-") or opt == "-":
                break
            if opt.startswith("--"):
                name, has_eq, val = opt.partition("=")
                i += 1
                if wname == "env" and name == "--split-string":
                    split_val = val if has_eq else (tokens[i] if i < len(tokens) else "")
                    if not has_eq and i < len(tokens):
                        i += 1
                    try:
                        extra = shlex.split(split_val, comments=True)
                    except ValueError:
                        extra = split_val.split()
                    tokens = extra + tokens[i:]
                    i = 0
                    break
                if not has_eq and name in vopts and i < len(tokens):
                    i += 1
            else:
                chars = opt[1:]
                i += 1
                if wname == "env" and "S" in chars:
                    pos = chars.index("S")
                    split_val = chars[pos + 1:] if pos + 1 < len(chars) else (tokens[i] if i < len(tokens) else "")
                    if pos + 1 >= len(chars) and i < len(tokens):
                        i += 1
                    try:
                        extra = shlex.split(split_val, comments=True)
                    except ValueError:
                        extra = split_val.split()
                    tokens = extra + tokens[i:]
                    i = 0
                    break
                for j, ch in enumerate(chars):
                    if ch in vopts:
                        if j == len(chars) - 1 and i < len(tokens):
                            i += 1
                        break
    return []


def cmd_name(argv: list) -> str:
    return os.path.basename(argv[0]) if argv else ""


def _options_and_operands(tokens, value_options, *, interspersed=False):
    """Parse option clusters and their values without treating values as operands."""
    options, operands = set(), []
    tokens = iter(tokens)
    for token in tokens:
        if token == "--":
            operands.extend(tokens)
            break
        if not token.startswith("-") or token == "-":
            operands.append(token)
            if not interspersed:
                operands.extend(tokens)
                break
        elif token.startswith("--"):
            option, attached, _ = token.partition("=")
            options.add(option)
            if option in value_options and not attached:
                next(tokens, None)
        else:
            for i, option in enumerate(token[1:], 1):
                options.add(option)
                if option in value_options:
                    if i == len(token) - 1:
                        next(tokens, None)
                    break
    return options, operands


def _segments_with_pipeline(command: str, depth: int = 0):
    """Keep preceding stages of the same pipeline for each xargs invocation."""
    raw_parts = split_segments(command)
    for body in _extract_subshells(command):
        raw_parts.append((body, ""))

    pipeline = []
    for raw, operator in raw_parts:
        raw = raw.strip()
        if not raw and operator == "\n" and pipeline:
            # A newline following a pipe continues the same pipeline.
            continue
        try:
            argv = shlex.split(raw, comments=True)
        except ValueError:
            # Unbalanced quotes: fall back to whitespace tokens rather than
            # denying. The old hook's fail-everything behavior is the bug.
            argv = raw.split()
        argv = _strip_wrappers(argv)
        if argv:
            name = cmd_name(argv)
            yield argv, raw, tuple(pipeline) if name == "xargs" else ()
            if depth < 3 and name in SHELLS:
                for idx, tok in enumerate(argv[1:], 1):
                    if tok == "--":
                        break
                    if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]:
                        payload = argv[idx + 1] if idx + 1 < len(argv) else ""
                        if payload:
                            yield from _segments_with_pipeline(payload, depth + 1)
                        break
        if argv and operator in ("|", "|&"):
            pipeline.append((argv, raw))
        else:
            pipeline.clear()


def segments(command: str, _depth: int = 0):
    """Yield argv and raw text for every shell segment."""
    for argv, raw, _ in _segments_with_pipeline(command, _depth):
        yield argv, raw
