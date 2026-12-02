# Doorman — working notes for agents

- **Map first, read second.** `graphify-out/GRAPH_REPORT.md` is the code/doc map (rebuild: `graphify update .`, no LLM cost). Use `graphify explain "<node>"` / `graphify path "A" "B"` before grepping broadly.
- **Spec:** `SPEC.md` (§6.13 install model), `docs/architecture.md`. Decision/finding history: `docs/TRACE.md`.
- **Tests:** `python3 -m unittest discover -s tests` (must stay green); `omarchy-plugin-validate .` rc=0.
- **Release:** verify with `scripts/release-verify <pkg>`; procedure in the `omarchy-signed-release` skill.
- **Hard rules:** privileged code must never read the plugin checkout; never test wrong-password sudo on the real account; ask before commit and again before push (the user runs commits via `!`); public text carries no personal data.
