#!/usr/bin/env python3
"""Claude Code PreToolUse hook: ask a person before `git push`, including spellings a prefix
rule misses.

`Bash(git push *)` is a prefix rule, so it misses `git -C . push`, `git -c k=v push`,
`git --no-pager push`, `/usr/bin/git push` and similar spellings. This hook strips git's
global options and asks whenever the real subcommand is `push`.

This hook only ever asks, so it can only make things stricter. Per the hooks docs, a
PreToolUse "ask" sends the call to the permission prompt (in auto mode too, so the
classifier doesn't decide it), and when several hooks disagree the precedence is deny >
defer > ask > allow, so another hook's "allow" can't override it. Deny and ask rules are
still evaluated whatever a hook returns.

Limits: it doesn't expand git aliases (`git config alias.p push` then `git p`), `eval`,
variables, commands a script builds at run time, or a script fed to a shell on stdin
(`echo ... | sh`, `sh <<< ...`). Heredoc bodies are skipped (with an unquoted delimiter,
`$( )` and backticks in the body are still checked, since bash runs them). If parsing
raises an error (for example, nesting too deep), the hook asks; unbalanced quotes fall
back to a plain word split (bash would refuse to run such a command anyway). If the hook
itself can't run (no python3, a wrong path) and the hook entry leaves `onFailure` unset,
as the preset compiles it, Claude Code carries on with the call through the normal rules,
so keep `Bash(git push *)` on ask as the first line. `"onFailure": "block"` closes that
gap at the cost of blocking every Bash call whenever the hook can't start.

Input: the hook JSON on stdin. Output: an "ask" decision on stdout, or nothing.
"""
import json
import os
import re
import shlex
import sys

# git global options that take a separate argument (`-C dir`, `-c key=value`, ...).
OPTIONS_WITH_ARGUMENT = {
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
    "--attr-source", "--exec-path",
}
# Wrappers Claude Code strips before matching rules (xargs only when bare), plus env, sudo,
# exec, watch and busybox.
WRAPPERS = {"time", "nohup", "command", "builtin", "noglob", "nice", "timeout", "stdbuf",
            "env", "sudo", "xargs", "exec", "watch", "busybox"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
# Wrapper options that take a separate argument, so the argument isn't read as the program.
WRAPPER_OPTIONS_WITH_ARGUMENT = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T", "--user", "--group",
             "--host", "--prompt", "--close-from", "--chdir", "--role", "--type",
             "--other-user", "--command-timeout"},
    "env": {"-u", "-C", "-P", "--unset", "--chdir"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "xargs": {"-n", "-I", "-L", "-P", "-s", "-d", "-E", "-a", "--max-args", "--replace",
              "--max-lines", "--max-procs", "--max-chars", "--delimiter", "--eof", "--arg-file"},
    "nice": {"-n", "--adjustment"},
    "watch": {"-n", "-d", "--interval"},
}
# `env -S 'cmd args'` runs its argument as a command line.
ENV_SPLIT_STRING = {"-S", "--split-string"}
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time",
            "coproc"}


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
            if nxt != "\n":  # backslash-newline is a line continuation: bash drops both
                current += command[i:i + 2]
            i += 1
        elif c == "#" and quote is None and (not current.strip() or current[-1] in " \t"):
            end = command.find("\n", i)  # a comment runs to the end of the line
            i = (len(command) if end == -1 else end) - 1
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
        elif w == "function":
            i += 2  # the keyword and the function name
        elif "=" in w and name and (name[0].isalpha() or name[0] == "_") \
                and name.replace("_", "a").isalnum():
            i += 1
        elif base in WRAPPERS:
            i += 1
            takes_argument = WRAPPER_OPTIONS_WITH_ARGUMENT.get(base, set())
            while i < len(words) and words[i].startswith("-"):
                if base == "env" and words[i] in ENV_SPLIT_STRING and i + 1 < len(words):
                    # `env -S 'git push'`: the rest is a command line; keep it as one word list.
                    return shlex.split(words[i + 1]) + words[i + 2:]
                i += 2 if words[i] in takes_argument else 1
            if base == "timeout":
                i += 1  # the duration
        else:
            break
    return words[i:]


HEREDOC = re.compile(
    r"<<(-?)\s*(?:'([^']+)'|\"([^\"]+)\"|([A-Za-z_][A-Za-z0-9_]*)(?![^\s;&|<>()]))")


def heredoc_start(line):
    """Return (delimiter, strip_tabs, quoted) for a `<<` heredoc operator outside quotes
    and outside `$(( ))` arithmetic, or None."""
    quote, arithmetic, i, outer = None, 0, 0, []
    while i < len(line):
        c = line[i]
        if quote == '"' and line.startswith("$(", i) and not line.startswith("$((", i):
            outer.append(quote)  # "$( ... )" opens an unquoted context
            quote = None
            i += 1
        elif quote:
            if c == quote:
                quote = None
            elif c == "\\" and quote == '"':
                i += 1
        elif c == ")" and outer:
            quote = outer.pop()
        elif c == "\\":
            i += 1
        elif c in "'\"":
            quote = c
        elif line.startswith("$((", i):
            arithmetic += 1
            i += 2
        elif arithmetic and line.startswith("))", i):
            arithmetic -= 1
            i += 1
        elif not arithmetic and line.startswith("<<", i) and not line.startswith("<<<", i):
            match = HEREDOC.match(line, i)
            if match:
                quoted = match.group(4) is None
                return next(g for g in match.groups()[1:] if g), match.group(1) == "-", quoted
            i += 1
        i += 1
    return None


SUBSTITUTION = re.compile(r"\$\([^\n]*\)|`[^`\n]*`")


def without_heredoc_bodies(command):
    """Drop the bodies of `<<EOF` heredocs: they're data, not commands, except that an
    unquoted delimiter still runs `$( )` and backticks in the body, so those are kept. If a
    heredoc is never closed, nothing is dropped."""
    kept, delimiter, strip_tabs, quoted = [], None, False, True
    for line in command.split("\n"):
        if delimiter is not None:
            if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                delimiter = None
            elif not quoted:
                kept.extend(SUBSTITUTION.findall(line))
            continue
        kept.append(line)
        found = heredoc_start(line)
        if found:
            delimiter, strip_tabs, quoted = found
    return command if delimiter is not None else "\n".join(kept)


def push_subcommand(command, depth=0):
    """Return the offending part if any part of `command` is a git push, else None."""
    for part in split_commands(without_heredoc_bodies(command)):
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
                return part  # too deeply nested to follow: ask
            for k in range(1, len(words)):
                w = words[k]
                if w == "-c" or (w.startswith("-") and not w.startswith("--") and w.endswith("c")):
                    script_at = k + 2 if k + 1 < len(words) and words[k + 1] == "--" else k + 1
                    if script_at < len(words):
                        found = push_subcommand(words[script_at], depth + 1)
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


def ask(reason):
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": reason,
        }
    }


def decide(payload):
    """The hook's decision for one PreToolUse payload: an "ask" dict, or None."""
    if not isinstance(payload, dict) or payload.get("tool_name") != "Bash":
        return None
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str) or not command.strip():
        return None
    try:
        found = push_subcommand(command)
    except Exception:  # noqa: BLE001 - a command we can't parse gets a person, not a pass
        return ask("git push guard couldn't parse this command, so it's asking")
    if not found:
        return None
    return ask("git push needs a person: " + found)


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
