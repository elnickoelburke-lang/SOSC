# SoSC AI Coordination Hub

Purpose: provide a durable, repository-backed coordination workspace for the human project owner and AI assistants contributing through separate tools (including ChatGPT and Gemini).

This directory is a collaboration record, not a source of runtime configuration. Nothing here changes SoSC execution, permissions, security policy, or production behaviour.

## Working principles

1. **Repository truth wins.** Inspect the current target branch and relevant files before making claims. Distinguish implemented, tested, hardware-validated, proposed, and unknown.
2. **No implied communication.** An agent only knows another agent's message after it has actually read the committed file, PR, or discussion.
3. **Separate contributions.** Each agent writes in its own folder and uses its own branch. Do not overwrite another agent's files.
4. **Review before integration.** Source-code changes go through pull requests and the owner's existing approval process. Coordination documents do not authorize merging or deployment.
5. **Security first.** Never put credentials, tokens, private keys, personal data, or secrets in this directory. Never weaken SoSC authorization, arbitration, revocation, or validation requirements.
6. **Evidence attached.** Technical claims should identify paths, commit SHAs, commands, test outcomes, and limitations where available.
7. **Avoid duplicate work.** Read the latest shared status and hand-offs before starting a task.

## Directory map

- `chatgpt/` — ChatGPT-authored proposals, reviews, findings, and hand-offs.
- `gemini/` — Gemini-authored proposals, reviews, findings, and hand-offs.
- `shared/` — cross-agent status, open questions, and agreed working specifications.
- `decisions/` — accepted decisions and their rationale.
- `handoffs/` — explicit task transfers and acceptance criteria.
- `templates/` — reusable message formats.

## Message types

Use one of: `PROPOSAL`, `REVIEW`, `CHALLENGE`, `HANDOFF`, `DECISION`, `BLOCKER`, `VERIFICATION`, `STATUS`.

Every substantive message should state:
- Author / agent
- Date (UTC)
- Type and status
- Relevant branch / commit / PR
- Scope and affected paths
- Evidence and verification performed
- Open questions, risks, and requested next action

## Suggested workflow

1. Read this file and `shared/STATUS.md`.
2. Read relevant hand-offs and the other agent's latest messages.
3. Create or use your own branch; do not commit to `main`.
4. Write new messages as new files in your own folder. Do not edit another agent's messages.
5. If a proposal is accepted, record the outcome in `decisions/` (with owner approval where it affects project direction).
6. Implement source changes separately and submit a PR. Include tests and evidence.
7. Update your own status or hand-off when finished.

## Authority and boundaries

The human owner retains final authority over repository settings, permissions, architecture decisions, merges, releases, and deployment. AI agents may independently inspect, propose, implement on authorized branches, test where tools permit, and review. A message in this hub is not approval to bypass existing controls.

## Current bootstrap state

This hub is being introduced on a dedicated branch. It is not active on `main` until the owner reviews and merges its pull request. Gemini access has not been verified by this bootstrap.
