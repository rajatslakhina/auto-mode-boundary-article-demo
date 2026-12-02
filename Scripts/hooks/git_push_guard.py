#!/usr/bin/env python3
"""Claude Code PreToolUse hook: ask a person before any `git push`, however it's spelled.

`Bash(git push *)` is a prefix rule, so it misses `git -C . push`, `git -c k=v push`,
`git --no-pager push`, `/usr/bin/git push` and similar spellings. This hook strips git's
global options and asks whenever the real subcommand is `push`.

It can only make things stricter. Per the hooks docs, a PreToolUse "ask" sends the call to
the permission prompt (in auto mode too, so the classifier doesn't decide it), and when
several hooks disagree the precedence is deny > defer > ask > allow, so another hook's
"allow" can't override it. Deny and ask rules are still evaluated whatever a hook returns.

Limits: it doesn't expand git aliases (`git config alias.p push` then `git p`), `eval`,
variables, or commands a script builds at run time. If the hook itself fails to run (no
python3, a crash), Claude Code treats that as a non-blocking error and the call continues
through the normal rules, so keep `Bash(git push *)` on ask as the first line.

Input: the hook JSON on stdin. Output: an "ask" decision on stdout, or nothing.
"""
import json
import os
import shlex
import sys

# git global options that take a separate argument (`-C dir`, `-c key=value`, ...).
OPTIONS_WITH_ARGUMENT = {
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
}
# Wrappers Claude Code strips before matching rules, plus env, sudo and exec.
WRAPPERS = {"time", "nohup", "command", "builtin", "noglob", "nice", "timeout", "stdbuf",
            "env", "sudo", "xargs", "exec"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time"}


def split_commands(command):
    """Split on && || ; | & and newlines outside quotes; add $( ), ` ` and <( ) bodies."""
    parts, current, quote, i = [], "", None, 0
    while i < len(command):
        c = command[i]
        nxt = command[i + 1] if i + 1 < len(command) else ""
        opens_substitution = nxt == "(" and (
            (quote is None and c in "$<>") or (quote == '"' and c == "$"))
        if quote == "'":
            current += c
            if c == "'":
                quote = None
        elif opens_substitution:
            depth, j = 0, i + 1
            while j < len(command):
                if command[j] == "(":
                    depth += 1
                elif command[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            parts.extend(split_commands(command[i + 2:j]))
            current += " x "
            i = j
        elif c == "`":
            end = command.find("`", i + 1)
            end = len(command) if end == -1 else end
            parts.extend(split_commands(command[i + 1:end]))
            current += " x "
            i = end
        elif c == "\\":
            current += command[i:i + 2]
            i += 1
        elif c in "\"'":
            if quote is None:
                quote = c
            elif quote == c:
                quote = None
            current += c
        elif quote is None and c in ";\n|&()":
            parts.append(current)
            current = ""
            if c in "|&" and nxt == c:
                i += 1
        else:
            current += c
        i += 1
    parts.append(current)
    return [p.strip() for p in parts if p.strip()]


def strip_prefixes(words):
    """Drop leading NAME=value assignments, shell keywords and wrappers (with their options)."""
    i = 0
    while i < len(words):
        w = words[i]
        base = os.path.basename(w)
        name = w.split("=", 1)[0]
        if w in KEYWORDS:
            i += 1
        elif "=" in w and name and (name[0].isalpha() or name[0] == "_") \
                and name.replace("_", "a").isalnum():
            i += 1
        elif base in WRAPPERS:
            i += 1
            if base == "nice" and i < len(words) and words[i] == "-n":
                i += 2
            while i < len(words) and words[i].startswith("-"):
                i += 1
            if base == "timeout":
                i += 1  # the duration
        else:
            break
    return words[i:]


def push_subcommand(command, depth=0):
    """Return the offending part if any part of `command` is a git push, else None."""
    for part in split_commands(command):
        try:
            words = shlex.split(part, posix=True)
        except ValueError:
            words = part.split()  # unbalanced quotes: best effort
        words = strip_prefixes(words)
        if not words:
            continue
        program = os.path.basename(words[0])
        if program in SHELLS:
            if depth >= 3:
                continue
            for k in range(1, len(words)):
                w = words[k]
                if w == "-c" or (w.startswith("-") and not w.startswith("--") and w.endswith("c")):
                    if k + 1 < len(words):
                        found = push_subcommand(words[k + 1], depth + 1)
                        if found:
                            return found
                    break
            continue
        if program != "git":
            continue
        i = 1
        while i < len(words):
            w = words[i]
            if w in OPTIONS_WITH_ARGUMENT:
                i += 2
            elif w == "--":
                i += 1
                break
            elif w.startswith("-"):
                i += 1
            else:
                break
        if i < len(words) and words[i] == "push":
            return part
    return None


def decide(payload):
    """The hook's decision for one PreToolUse payload: an "ask" dict, or None."""
    if payload.get("tool_name") != "Bash":
        return None
    command = (payload.get("tool_input") or {}).get("command") or ""
    found = push_subcommand(command)
    if not found:
        return None
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": "git push needs a person, however it's spelled: " + found,
        }
    }


def main():
    try:
        payload = json.load(sys.stdin)
    except (ValueError, OSError):
        return 0
    decision = decide(payload)
    if decision:
        json.dump(decision, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
