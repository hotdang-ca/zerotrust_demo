## Agent skills

### Issue tracker

Issues and specs are tracked as local markdown files under `docs/specs/<feature>/`. See `docs/agents/issue-tracker.md`.

### Triage labels

Uses the default five-role triage label vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`GLOSSARY.md` and `docs/adr/` at the repo root). See `docs/agents/domain.md`.

### Local environment

Workspaces live under `packages/sdk`, `packages/server`, `packages/web`, and `packages/tests`. Integration tests require PostgreSQL running on `localhost:5433` — run `npm run db:up` before `npm test`.
