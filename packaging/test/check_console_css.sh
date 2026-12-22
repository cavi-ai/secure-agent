#!/bin/bash
# check_console_css.sh — fail if the console stylesheets use a CSS custom
# property that is never defined, define a @keyframes name twice, or hardcode
# off-token literal font-size / border-radius px|rem values.
# Regression guard: an undefined var(--x) renders as an invisible control
# (the critical posture dot once shipped that way), a duplicate @keyframes
# silently overrides the earlier animation, and literal sizes/radii bypass
# the design token scale.
set -eu

web_dist="$(dirname "$0")/../../daemon/internal/api/web_dist"
style_css="$web_dist/style.css"
monitoring_css="$web_dist/monitoring.css"

used=$(grep -hoE 'var\(--[a-zA-Z0-9-]+' "$style_css" "$monitoring_css" | sed 's/var(//' | sort -u)
defined=$(grep -hoE '(^[[:space:]]*|\{[[:space:]]*)--[a-zA-Z0-9-]+:' "$style_css" "$monitoring_css" | tr -d '{ :' | sort -u)

missing=$(comm -23 <(printf '%s\n' "$used") <(printf '%s\n' "$defined"))
if [ -n "$missing" ]; then
    echo "console css: custom properties used but never defined:" >&2
    printf '  %s\n' $missing >&2
    exit 1
fi

dupes=$(grep -hoE '^@keyframes [a-zA-Z0-9-]+' "$style_css" "$monitoring_css" | awk '{print $2}' | sort | uniq -d)
if [ -n "$dupes" ]; then
    echo "console css: duplicate @keyframes (later definition silently wins):" >&2
    printf '  %s\n' $dupes >&2
    exit 1
fi

python3 -c '
import pathlib, re, sys

lit_re = re.compile(r"^(\d*\.?\d+)(px|rem)$")
decl_re = re.compile(r"(?<![-\w])(font-size|font|border-radius)\s*:\s*([^;{}]+)")
skip_fn = ("calc(", "clamp(", "min(", "max(")
errors = []

for path_str in sys.argv[1:]:
    path = pathlib.Path(path_str)
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), path.read_text(), flags=re.S)
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if re.match(r"^--[\w-]+\s*:", stripped):
            continue
        if re.match(r"^:root\b.*\{[^}]*\}", stripped):
            continue
        for m in decl_re.finditer(line):
            prop, val = m.group(1), m.group(2).strip()
            if any(fn in val for fn in skip_fn):
                continue
            if prop == "border-radius":
                for tok in val.split():
                    lm = lit_re.match(tok)
                    if lm and float(lm.group(1)) not in (0, 1):
                        errors.append(f"{path.name}:{lineno}: literal {prop}: {val}")
                        break
            else:
                for tok in val.split():
                    head = tok.split("/", 1)[0]
                    if lit_re.match(head):
                        errors.append(f"{path.name}:{lineno}: literal {prop}: {val}")
                        break

if errors:
    print("console css: non-token literal font-size / border-radius found:", file=sys.stderr)
    for e in errors:
        print(f"  {e}", file=sys.stderr)
    sys.exit(1)
' "$style_css" "$monitoring_css"

echo "console css: all custom properties defined, no duplicate keyframes, all font-size/border-radius tokenized"
