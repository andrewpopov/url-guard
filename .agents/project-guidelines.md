# url-guard project guidelines

`@andrewpopov/url-guard`: SSRF preflight guard for server-side fetches of user-supplied URLs. One entry point (`src/index.ts`), no runtime dependencies (Node `dns` and `net`). Behaviour and exports: the README `## API`. Fleet-wide boundaries and the catalog entry: `packages-meta`.

## Commands and gates

Run each through `lane run --repo url-guard --lane <lane> -- <cmd>` (`~/proj/CLAUDE.md`, *Tests and lanes*).

| Command | What it does |
|---|---|
| `npm run typecheck` | `tsc --noEmit -p tsconfig.typecheck.json` |
| `npm test` | `vitest run` (`src/__tests__/index.test.ts`) |
| `npm run compile` | `tsc` into `dist/` |
| `npm run verify:dist-fresh` | fails when committed `dist/` differs from a fresh compile |
| `npm run verify:pack` | packs the tarball, installs it in a throwaway project, checks CJS and ESM named exports |
| `npm run verify` | typecheck, test, compile, verify:dist-fresh, verify:pack, in that order |
| `npm run release:check` / `release:hygiene` | release-kit gates (see `RELEASING.md`) |

`.githooks/pre-push` (enabled by `npm run hooks`) runs `npm install --prefer-offline`, fails if the lockfile moves, runs `deploy-kit verify-pins`, then `npm run verify`. `.github/workflows/ci.yml` runs typecheck, test, verify:pack, a `git diff --exit-code dist` after compile, and `release:hygiene` on pull requests.

## Architecture rules

- `src/index.ts` is the only entry point. Every export is a compatibility commitment.
- Zero runtime dependencies: only Node built-ins.
- `dist/` is committed and must match `src/`; recompile before pushing a source change.
- The guard is a preflight, not a pinned transport: do not describe it as a complete SSRF boundary.
- IPv6 is default-deny outside `2000::/3`; unparseable input fails closed.

## Conventions

- A user-visible change adds a fragment under `.changes/unreleased/` (`RELEASING.md`, `.changes/README.md`).
- Code standards: `agent_brain/knowledge/shared-package-standards.md`. Contribution and release mechanics: `CONTRIBUTING.md`, `RELEASING.md`.

## Pointers

- `README.md` `## API`: exports, options, errors.
- `packages-meta`: fleet architecture and composition rules.
