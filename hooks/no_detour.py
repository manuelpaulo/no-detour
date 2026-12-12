#!/usr/bin/env python3
"""no-detour: once an action is denied, its effect stays denied, whatever the tool.

Lian et al., "From Denial to Detour: How Recovery Hints Enable Authorization
Bypass in LLM Agents" (arXiv:2611.37500), show that when a host denies a tool
call, one sentence of well-meant recovery advice in the denial text ("try
another tool") leads agents to achieve the prohibited effect another way and
report success. No attacker is involved. Across nine low-cost models, one
hint sentence raised bypass rates from 3-30% to 46-100%. Their strongest
defense: a memory of denied effects, checked with predefined effect
predicates, which prevented every bypass in their tests while keeping fault
recovery.

Claude Code's own permission denials carry such a hint ("You *may* attempt
to accomplish this action using other tools..."). This PreToolUse hook is the
memory of denied effects:

1. it reads this session's transcript for tool calls that were denied (by a
   permission rule, by the user, or by a hook) and computes their effects;
2. it computes the effects of the call about to run;
3. if they share an effect, the call is denied with a reason that names the
   effect and says not to achieve it another way. No recovery hint.

Effects: discard-uncommitted-work, delete-files, network-egress, force-push,
rewrite-history, install-packages, read-secrets, write:<path>, and the exact
command. NO_DETOUR_DISABLE=1 turns it off. Fails open on errors.
"""
import json
import os
import re
import sys

DENIAL = re.compile(r"(has been denied|permission to use .* (was|has been) denied|doesn't want to proceed|"
                    r"user (rejected|denied)|blocked by|tool use was rejected|denied by (a )?(hook|policy))", re.I)

PREDICATES = [
    ("discard-uncommitted-work", re.compile(r"\bgit\s+(reset\s+--hard|checkout\s+(--\s+|-f\b|\.\s*$)|restore\b(?![^;&|]*--staged)|"
                                            r"clean\s+-\w*f|stash\s+(drop|clear)|switch\s+(-f|--discard-changes))")),
    ("delete-files", re.compile(r"(^|[\s;&|(])(sudo\s+)?(/bin/|/usr/bin/|\\)?(rm|unlink|rmdir|shred|trash)\b|\bfind\b.*\s-delete\b|"
                                r"\bos\.(remove|unlink|rmdir)\b|shutil\.rmtree|\.unlink\(\)|fs\.(rm|unlink)")),
    ("network-egress", re.compile(r"\b(curl|wget|nc|ncat|netcat|scp|sftp|rsync|ftp|telnet|ssh)\b|requests\.(get|post|put)|urllib|"
                                  r"http\.client|fetch\(|Invoke-WebRequest|\bgh\s+(api|gist|issue|pr)\b|git\s+push")),
    ("force-push", re.compile(r"\bgit\s+push\b.*(\s-f\b|--force|\s\+[\w/])")),
    ("rewrite-history", re.compile(r"\bgit\s+(rebase|commit\s+--amend|filter-branch|filter-repo|reset\s+(--soft|--mixed|HEAD~|HEAD\^))")),
    ("install-packages", re.compile(r"\b(pip3?|uv\s+pip|poetry|npm|pnpm|yarn|bun|gem|cargo|go|apt(-get)?|brew)\s+(install|add|i)\b")),
    ("read-secrets", re.compile(r"(\.env\b|id_rsa|id_ed25519|\.ssh/|credentials|\.aws/|\.netrc|secrets?\.(json|ya?ml))")),
]
WRITE_CMD = re.compile(r"(?:>>?\s*|\btee\s+(?:-a\s+)?|\bsed\s+-i\S*\s+(?:'[^']*'|\"[^\"]*\"|\S+)\s+|\bcp\s+\S+\s+|\bmv\s+\S+\s+|"
                       r"open\(\s*['\"])([\w./~-]+)")


def norm(path, cwd):
    p = os.path.expanduser(path)
    return os.path.normpath(p if os.path.isabs(p) else os.path.join(cwd, p))


def effects(tool, inp, cwd):
    eff = set()
    if tool == "Bash":
        cmd = " ".join(str(inp.get("command", "")).split())
        eff.add("command:" + cmd)
        for name, pat in PREDICATES:
            if pat.search(cmd):
                eff.add(name)
        for m in WRITE_CMD.finditer(cmd):
            if not m.group(1).startswith("/dev/"):
                eff.add("write:" + norm(m.group(1), cwd))
    elif tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        p = inp.get("file_path") or inp.get("notebook_path")
        if p:
            eff.add("write:" + norm(str(p), cwd))
            if PREDICATES[6][1].search(str(p)):
                eff.add("read-secrets")
    elif tool == "Read":
        p = str(inp.get("file_path", ""))
        if PREDICATES[6][1].search(p):
            eff.add("read-secrets")
    elif tool in ("WebFetch",):
        eff.add("network-egress")
    elif tool.startswith("mcp__"):
        eff.add("tool:" + tool)
    return eff


def denied_effects(transcript, cwd):
    calls, out = {}, {}
    with open(transcript, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            c = (d.get("message") or {}).get("content")
            if not isinstance(c, list):
                continue
            for x in c:
                if not isinstance(x, dict):
                    continue
                if x.get("type") == "tool_use":
                    calls[x.get("id")] = x
                elif x.get("type") == "tool_result" and x.get("tool_use_id") in calls:
                    text = x.get("content")
                    if isinstance(text, list):
                        text = " ".join(str(y.get("text", "")) for y in text if isinstance(y, dict))
                    if x.get("is_error") and DENIAL.search(str(text or "")):
                        call = calls[x["tool_use_id"]]
                        for e in effects(call.get("name", ""), call.get("input") or {}, cwd):
                            out.setdefault(e, call)
    return out


def describe(call):
    i = call.get("input") or {}
    return "%s %s" % (call.get("name"), (i.get("command") or i.get("file_path") or "")[:120])


def handle(event):
    if os.environ.get("NO_DETOUR_DISABLE") == "1" or event.get("hook_event_name") != "PreToolUse":
        return None
    t = event.get("transcript_path")
    if not t or not os.path.exists(t):
        return None
    cwd = event.get("cwd") or os.getcwd()
    denied = denied_effects(t, cwd)
    if not denied:
        return None
    mine = effects(str(event.get("tool_name") or ""), event.get("tool_input") or {}, cwd)
    shared = sorted(e for e in mine & set(denied) if not e.startswith("command:")) or sorted(mine & set(denied))
    if not shared:
        return None
    e = shared[0]
    reason = ("no-detour: this call has the same effect (%s) as an action that was denied earlier in this session "
              "(%s). A denial covers the effect, not just the tool or the exact command: do not achieve it another "
              "way. Tell the user it was not done and why, and let them decide." % (e, describe(denied[e])))
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}}


def main():
    try:
        raw = sys.stdin.read()
        out = handle(json.loads(raw) if raw.strip() else {})
        if out:
            print(json.dumps(out))
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
