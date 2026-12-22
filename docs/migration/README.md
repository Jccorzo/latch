# Migration guides

A guide here helps someone who already approves an agent's actions some other
way, and wants the same result with Latch.

| Guide | State |
|:--|:--|
| [Claude Code's permission prompts and rules](claude-code-permissions.md) | written |
| Codex approval policies and rules | not written |
| Vibe Kanban | not written |
| CodeLayer / HumanLayer | not written |
| 1Code | not written |
| Automaker | not written |
| Arbor | not written |
| pine | not written |
| HyprDesk | not written |
| SparkieADE | not written |
| Agora | not written |
| ariana | not written |
| DevThrottle | not written |
| Phosphor | not written |
| Proliferate | not written |
| stagewise | not written |

The last fourteen are the entries that the
[compatibility matrix](../../compat/matrix.csv) lists as closed or archived.
They are not written, because nobody has looked at those tools for this
purpose. A guide written from memory would be worse than none.

## Format

Every guide has these parts, in this order:

1. **What changes.** A few sentences, including what gets worse.
2. **What this guide is based on.** What was checked, and against what. What
   was not is marked "To verify:".
3. **How the two fit together.** Who decides first, and who wins.
4. **Mapping.** A table from each old setting to the Latch setting, with "no
   equivalent" where there is none.
5. **Steps.** Each can be undone.
6. **Check it.** How to see that the new rules do what you meant, without
   running anything dangerous.
7. **Going back.**

Rules for authors:

- Check the Latch side against the code or
  [configuration.md](../configuration.md).
- Check the other tool's side against its documentation or source, and name
  the page and the date.
- Say where Latch asks less than before, not only where it asks more.
