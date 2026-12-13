# AI Agent Instructions

Greeclimate is an async Python package for discovering, binding, and controlling Gree-compatible HVAC devices. Library code lives in `greeclimate/`, the emulator in `gree_emulator/`, and tests in `tests/`. Use `gree.py` and `python -m gree_emulator` for manual development. Treat extracted mobile-app assets as reference material, not primary source code.

## Git Commit Guidelines

- Use Conventional Commits (`feat:`, `fix:`, `chore:`, etc.) so semantic-release can classify changes. Never edit `CHANGELOG.md` directly; semantic-release generates it.
- Do not amend, squash, or rebase commits already pushed to a PR branch after the PR opens. Add follow-up commits so reviewers can see what changed since their last review.
- Do not commit virtual environments, caches, coverage output, or generated release artifacts unless the release process explicitly requires them.

## Pull Requests

- When opening a pull request, use the repository's PR template (`.github/PULL_REQUEST_TEMPLATE.md`). NEVER REMOVE ANYTHING from the template.
- Do not remove checkboxes that are not checked — leave all unchecked checkboxes in place so reviewers can see which options were not selected.
- Open an issue before submitting a PR for a feature request or bug fix. Describe the behavior change, link related issues, and list the test commands run. For discovery, binding, or protocol changes, include the relevant device model or sanitized packet-capture context.
- Call out backward-incompatible changes and explain how users should migrate.

## Code Review

- Start review comments with a short sentence summarizing the suggested fix. Focus on correctness, compatibility, and maintainability; leave mechanical style and formatting to Ruff.
- Flag comments that explain what straightforward code does instead of why it does it.
- Keep dependency-bump PRs limited to the bump and changes it requires.
- Check that contributor PR descriptions retain every template section and checklist item, including unchecked boxes. Skip the template check for automated dependency-bot PRs, not the rest of the review.

## Development Commands

Use the repository-root `venv/` as the only virtual environment. Reuse it if it exists; otherwise create and populate it:

```bash
python -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install ruff==0.17.7 pytest pytest-asyncio pytest-cov
```

With the virtual environment active, run the same lint and format checks as CI:

```bash
ruff check .
ruff format --check .
```

Run `ruff format .` to apply formatting. For release tooling, install Node dependencies with `npm ci`; releases use `npx semantic-release`.

## Python Compatibility

- Keep code compatible with the minimum declared in `setup.py` (currently Python 3.10). Do not raise it incidentally.
- Check the GitHub Actions matrix and `tox.ini` separately. Report which Python versions you actually exercised.

## Testing

- Use `python -m pytest` from the active virtual environment. The suite uses `pytest-asyncio` with `asyncio_mode = auto` in `setup.cfg`. Run the affected test files first; for full coverage, run `python -m pytest --cov-report=xml --cov=greeclimate tests/`.
- Name test files `test_*.py`. Use shared fixtures in `tests/conftest.py` and helpers in `tests/common.py`. Put reported-issue regressions in `tests/test_issues.py` when appropriate.
- Add coverage for affected state changes, packet parsing, binding, and error handling when changing device or network logic.
- Prefer concrete types. If a test needs a fixture but does not use its value, prefer `@pytest.mark.usefixtures`. Use named `pytest.param` cases to cover different inputs or outcomes without branching inside the test.

## GitHub Actions Workflows

- Validate an edited workflow with `actionlint` before submitting it.

## Good Practices

- Use 4-space indentation, `snake_case` for functions and variables, `PascalCase` for classes and enums, and explicit `async`/`await` for network behavior.
- Keep public API changes in `greeclimate/__init__.py` intentional. Prefer small, focused modules and avoid broad rewrites of protocol or encryption code without tests.
- Use direct dictionary access when validation guarantees the key exists. Keep `try` blocks limited to operations expected to raise the exceptions being handled.
- Keep comments short and explain non-obvious constraints or workarounds, not what the next line does. Avoid decorative divider comments.

## Documentation and Security

- Do not edit `README.md`, `docs/MIDS.md`, or `docs/HIDS.md` unless explicitly requested. Keep documentation edits focused; do not add unsolicited explanations, reference tables, evidence summaries, or architecture or recovery guides.
- Do not publish private network captures, device keys, IP addresses, or credentials. Scrub captures and logs before adding them to `samples/` or attaching them to issues.

## AI Policy

Follow the repository's [AI policy](AI_POLICY.md). Autonomous AI contributions are not accepted. A human must review, understand, and be able to explain every change before submission. Do not autonomously open issues or pull requests or post unreviewed comments. Do not use AI to generate answers to maintainers' questions; grammar and clarity edits to a human-written answer are allowed.
