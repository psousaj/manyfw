# Issue tracker: GitHub

Issues and PRDs for this repo live as GitHub issues.

## Repository

- Owner: `psousaj`
- Repository: `manyfw`
- PRs are not treated as a separate triage request surface.

## Conventions

- Create, read, list, comment, and edit issues with the GitHub CLI (`gh`).
- Apply and remove labels without replacing unrelated labels.
- Close issues with an explicit reason and comment when appropriate.
- Issue numbers may also identify pull requests; resolve the object before triaging.

## Implementation

- Use the issue and linked specs to determine scope; record materially relevant
  assumptions, hazards, and affected interfaces. The
  [roadmap](../ROADMAP.md) owns release sequencing and gates.
- When creating an issue branch, use `feat/<issue-number>-<short-scope>`.
  Keep a requested PR focused on one issue and include `Closes #N`, reproducible
  test evidence, limitations, safety assessment, and rollback implications.

## Triage

Use the [canonical state and category labels](triage-labels.md) when triaging.
