# Contributing guidelines

We 💙 [Pull Requests](https://help.github.com/articles/about-pull-requests/)
for fixing issues or adding features. Thanks for your contribution!

Please read our [code of conduct](code_of_conduct.md), which is based on
[![Contributor Covenant](https://img.shields.io/badge/Contributor%20Covenant-2.1-4baaaa.svg)](code_of_conduct.md)

For small changes, especially documentation, you can simply use the "Edit"
button to update the Markdown file, and start the
[pull request](https://help.github.com/articles/about-pull-requests/) process.
Use the preview tab in GitHub to make sure that it is properly formatted
before committing.
A pull request will cause integration tests to run automatically, so please
review the results of the pipeline and correct any mistakes that are reported.

If you plan to contribute often or have a larger change to make, it is best to
setup an environment for contribution, which is what the rest of these
guidelines describe.

## Reporting bugs

Report bugs in the [GitHub issue tracker](https://github.com/sbomify/sbomify/issues).
Search the existing issues first. If yours is new, open one and include:

- The sbomify version. It is in the page footer. Say if you use
  [app.sbomify.com](https://app.sbomify.com) or host sbomify yourself.
- The steps that lead to the bug
- What you expected, and what happened instead
- Log lines or screenshots, if they help

Issues are public. Remove tokens, names and customer data before you post.

**Do not report a vulnerability in an issue.** Follow the
[security policy](SECURITY.md#reporting-a-vulnerability) instead.

## Requirements for a pull request

### Coding style

Contributions must follow these style guides:

| Language | Style guide | Checked by |
| --- | --- | --- |
| Python | [PEP 8](https://peps.python.org/pep-0008/), with lines of up to 120 characters and the formatting of [Black](https://black.readthedocs.io/en/stable/the_black_code_style/current_style.html). Type hints are required. | `ruff check`, `ruff format`, `mypy` |
| TypeScript | The [typescript-eslint recommended rules](https://typescript-eslint.io/users/configs/#recommended). Plain JavaScript is not accepted. | `bun lint`, `bun run type-check` |
| Django templates | The [djLint rules](https://djlint.com/docs/linter/) | `djlint` |
| Markdown | The [markdownlint rules](https://github.com/DavidAnson/markdownlint#rules--aliases) | `markdownlint` |

The settings are in `pyproject.toml`, `eslint.config.js` and
`.markdownlint.json`. CI runs these checks on every pull request. Run them
yourself with `uv run pre-commit run --all-files`.

Project conventions, such as naming, UI text and Django views, are in
[AGENTS.md](AGENTS.md#key-conventions). For the stack, and for how dependencies
are handled, see [DEVELOPER.md](DEVELOPER.md).

### Tests

Every major change must add or update automated tests in the same pull request.
A major change is a new feature, a change in behaviour, a new or changed API
endpoint, or a new or changed permission rule.

- New functionality needs tests that cover it.
- Changed behaviour needs its existing tests updated.
- A bug fix needs a regression test, one that fails without the fix.

This applies to Python and to TypeScript. Python tests run with pytest and are in
the `tests` directory of each app. TypeScript tests run with `bun test` and are
next to the code, in `*.spec.ts` files.

### Signed commits

Sign your commits. The `master` branch accepts only
[signed commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits).

## Code review

Every change to `master` goes through a pull request.

- CI runs the style checks, the tests, a build of the Docker image and the code
  scans. Correct what they report.
- GitHub Copilot reviews each pull request on every push. Changes to workflows
  and actions also request a review from the maintainers, see
  [CODEOWNERS](.github/CODEOWNERS).
- The change must meet the requirements above. In UI code, a raw hex colour or
  text that breaks the [copy rules](AGENTS.md#copy-anything-a-user-reads) blocks
  the pull request.
- GitHub allows the merge when every review thread is resolved, every commit is
  signed and CodeQL reports no new error and no new security alert of high
  severity or above.

## Development Environment Setup

### GitHub Repository Clone

To prepare your dedicated GitHub repository:

1. Fork in GitHub <https://github.com/sbomify/sbomify>
2. Clone _your forked repository_ (e.g., `git clone git@github.com:yourname/sbomify`)
3. Set your remotes as follows:

   ```sh
   cd sbomify
   git remote add upstream git@github.com:sbomify/sbomify.git
   git remote set-url upstream --push DISABLED
   ```

   Running `git remote -v` should give something similar to:

   ```text
   origin  git@github.com:yourname/sbomify.git (fetch)
   origin  git@github.com:yourname/sbomify.git (push)
   upstream        git@github.com:sbomify/sbomify.git (fetch)
   upstream        DISABLED (push)
   ```

   The use of `upstream --push DISABLED` is to prevent those
   with `write` access to the main repository from accidentally pushing changes
   directly.

### Development Process

1. Fetch latest changes from main repository:

   ```sh
   git fetch upstream
   ```

1. Reset your fork's `master` branch to exactly match upstream `master`:

   ```sh
   git checkout master
   git reset --hard upstream/master
   git push --force
   ```

   **IMPORTANT**: Do this only once, when you start working on new feature as
   the commands above will completely overwrite any local changes in `master` content.
1. Edit, edit, edit, and commit your changes to Git:

   ```sh
   # edit, edit, edit
   git add *
   git commit -S -m 'A useful commit message'
   git push
   ```

1. How to run tests:

   Follow the [repository test commands](AGENTS.md#testing). For frontend work,
   also read [UI change considerations and CI](docs/ui-change-considerations.md)
   for shared component coverage, browser fixtures and screenshot review.

1. Open a new Pull Request to the main repository using your `master` branch
