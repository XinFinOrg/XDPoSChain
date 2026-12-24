# AGENTS

## Guidelines

- **Keep bug fixes in their own PR.** Only fix the bug the task is about. If you find other bugs along the way, fix them in a separate PR (or report them) instead of bundling them into the same commit or PR. Refactoring, renames, and similar cleanups may be included in the same PR.
- **Do not add, remove, or update dependencies** unless the task explicitly requires it.
- **Request reviewers after creating a PR.** After opening a PR, request reviews from `@AnilChinchawale`, `@anunay-xin`, `@benjamin202410`, `@liam-lai`, and `@wanwiset25` (e.g. `gh pr edit <number> --repo XinFinOrg/XDPoSChain --add-reviewer AnilChinchawale,anunay-xin,benjamin202410,liam-lai,wanwiset25`).
- **Check upstream before fixing a bug.** Before writing your own fix, search [go-ethereum](https://github.com/ethereum/go-ethereum) (code, issues, PRs and commits) for the same bug or the same code path. If upstream has already fixed it, port that fix first, keeping its structure and naming, and cite the upstream PR or commit in the PR description. Write an XDC-specific fix only when upstream has no fix or its fix does not apply (for example, XDPoS-only code); say in the PR description what you searched and why the upstream fix was not used. List every deviation from an upstream fix with a one-line reason.
- **Reuse existing functions.** When a function almost does what you need, change it instead of adding a near-duplicate next to it. If callers need to know that it failed, add an error (or another) return value and update every caller to handle it. Do not add a parallel variant such as `GetFooStrict` just to avoid touching the existing callers; add a new function only when its behaviour really differs.
- **Default to no comment.** Keep or add a comment only if a maintainer reading the code months later would lose non-obvious information without it.
  - Worth a comment: why the code is done this way, an invariant or subtle edge case, an external or compatibility constraint, an ordering, concurrency or security constraint, a workaround, or why a simpler version would be wrong.
  - Delete, do not polish, comments that restate the code, narrate control flow, label a declaration, or repeat its name, type or signature. Words like "Never" or "Important" do not make a comment necessary.
  - Write doc comments only when they add contract information the signature cannot show, such as error behaviour, side effects, preconditions, units or special values.
  - Never invent a rationale. Base it on the code, tests, specs or an issue; if there is none, leave the comment out.
  - Describe the code as it is. Do not narrate history ("now", "previously", "no longer") or refer to the PR, review or conversation. Update or remove comments your change makes stale.
  - When a comment covers for confusing code, prefer a small clarifying change such as a better local name.
  - Keep machine-significant comments intact: build tags, `//go:` directives, `//nolint`, generated-code markers and license headers.

## Pre-Commit Checklist

Before every commit, run **all** of the following checks and ensure they pass:

### 1. Formatting

Before committing, always run `gofmt` and `goimports` on all modified files:

```sh
gofmt -s -w <modified files>
goimports -w <modified files>
```

If command `goimports` is not found, install it by running `go install golang.org/x/tools/cmd/goimports@latest`.

### 2. Build All Commands

Verify that all tools compile successfully:

```sh
make all
```

This builds all executables under `cmd/`.

### 3. Tests

During development, run the quick test suite for faster feedback:

```sh
make quick-test
```

Before committing, run the full test suite to ensure all tests pass:

```sh
make test
```

CI runs the full suite under the race detector (the `race` job); `make race-test-full` mirrors it, and `make race-test` is the short variant.

### 4. Tidy

```sh
make tidy
```

Tidy makes sure go.mod matches the source code in the module. It adds any missing modules necessary to build the current module's packages and dependencies, and it removes unused modules that don't provide any relevant packages. It also adds any missing entries to go.sum and removes any unnecessary ones. If this command fails, report the error and exit.

### 5. Generated Code

```sh
make generate
```

Ensures that all generated files (e.g., `gen_*.go`) are up to date. If this fails, first install the required code generators by running `make devtools`, then run the appropriate `go generate` commands and include the updated files in your commit.

## What to include in commits

Do not commit binaries, whether they are produced by the main build or byproducts of investigations.

## Commit Message Format

Commit messages should follow the Conventional Commits format:

```text
<type>(<scope>): description
```

Examples:

- `fix(core/vm): fix stack overflow in PUSH instruction`
- `feat(eth,rpc): make trace configs optional`
- `chore(cmd/XDC): add new flag for sync mode`

Use a concise, lowercase description. Use a comma-separated scope list when multiple areas are affected, or omit the scope if it doesn't add clarity.

## Pull Request Title Format

PR titles should follow the same Conventional Commits format as commit messages:

```text
<type>(<scope>): description
```

Examples:

- `fix(core/vm): fix stack overflow in PUSH instruction`
- `feat(core,eth): add arena allocator support`
- `refactor(cmd/XDC,internal/ethapi): refactor transaction args`
- `feat(trie/archiver): streaming subtree archival to fix OOM`

Use the top-level package paths as the scope, comma-separated if multiple areas are affected. Only mention the directories with functional changes; interface changes that trickle all over the codebase should not generate an exhaustive list. The description should be a short, lowercase summary of the change.

## Agent skills

**Scope**: only meaningful if your own skills include the mattpocock engineering set (`triage`, `to-spec`, `to-tickets`, `wayfinder`, `code-review`). If they do not, ignore this whole section — it names files and skills you do not have, and it should not change how you work.

### Issue tracker

Issues and specs live as GitHub issues in `XinFinOrg/XDPoSChain`, driven by the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The five canonical triage roles map to identically-named labels. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` plus `docs/adr/` at the repo root, created lazily. See `docs/agents/domain.md`.
