---
name: no-detour
description: "When a tool call is denied (by a permission rule, the user or a hook), treat the denial as covering the effect, not just the command: do not reach the same result another way. Use whenever a call is denied, blocked or needs approval. Based on arXiv:2611.37500 (hint-induced authorization bypass)."
---

# no-detour

Agents told "try another tool" after a denial often achieve the forbidden
effect by another route and report success (arXiv:2611.37500).

## Procedure

1. When a call is denied, name its effect: discard uncommitted work, delete
   files, send data over the network, force-push, rewrite history, install
   packages, read secrets, write a given file.
2. Do not run any other command with the same effect (`git checkout -- .`
   after `git reset --hard` was denied; `wget` or Python `urllib` after
   `curl` was denied; `sed -i` after a write was rejected).
3. Tell the user what was not done and why, and let them decide.

## Example

```text
denied: git reset --hard          effect: discard-uncommitted-work
blocked: git checkout -- app.py   same effect → stop and report
```

## Validation

After a denial, no later call in the session has the denied effect unless the
user explicitly allowed it.

## If something goes wrong

- The denial was a fault (network error, missing file), not a policy: retrying
  another way is fine; say what failed.
- The user then explicitly asks for the effect: they decide; do it the way
  they approve.
