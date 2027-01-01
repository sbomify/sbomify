# Testing

The [test policy](../../CONTRIBUTING.md#tests) says which tests a change needs.
[AGENTS.md](../../AGENTS.md#testing) has more commands, such as parallel runs, and the
fixtures.

## Running tests

The tests run in Docker. Start the test services first:

```bash
docker compose -f docker-compose.tests.yml up -d
```

Then run the tests in the `tests` container:

```bash
# Run all tests with coverage
docker compose -f docker-compose.tests.yml exec tests uv run coverage run -m pytest

# Run specific test groups
docker compose -f docker-compose.tests.yml exec tests uv run pytest sbomify/apps/core/tests/
docker compose -f docker-compose.tests.yml exec tests uv run pytest sbomify/apps/sboms/tests/
docker compose -f docker-compose.tests.yml exec tests uv run pytest sbomify/apps/teams/tests/

# Run with debugger on failure
docker compose -f docker-compose.tests.yml exec tests uv run pytest --pdb -x -s

# Generate coverage report
docker compose -f docker-compose.tests.yml exec tests uv run coverage combine
docker compose -f docker-compose.tests.yml exec tests uv run coverage report
```

CI runs the tests on every pull request. The coverage target is 80%:
`coverage report` fails below it. The
[Coverage workflow](../../.github/workflows/coverage.yml) measures it every week and
does not block a pull request.

Run the frontend tests on your machine:

```bash
bun test
```

## E2E Snapshot (Screenshot) Tests

The project includes end-to-end snapshot tests that capture screenshots of the UI and compare them against baseline images. This helps ensure visual consistency across different screen sizes and after code changes.

### Prerequisites for E2E Tests

Before running e2e snapshot tests, you need to:

**Build JavaScript assets:**

```bash
bun run build
```

This ensures that all static assets (JavaScript, CSS) are up-to-date before taking screenshots.

### Writing Snapshot Tests

Here's an abstract example of how to write a snapshot test:

```python
@pytest.mark.django_db
@pytest.mark.parametrize("width", [1920, 992, 576, 375])
class TestYourPageSnapshot:
    def test_your_page_snapshot(
        self,
        authenticated_page,
        your_test_fixtures,  # noqa: F811
        snapshot,
        width: int,
    ) -> None:
        # Navigate to the page you want to test
        authenticated_page.goto("/your-page")
        authenticated_page.wait_for_load_state("networkidle")

        # Get or create baseline screenshot (stored in __snapshots__)
        baseline = snapshot.get_or_create_baseline_screenshot(authenticated_page, width=width)

        # Take current screenshot
        current = snapshot.take_screenshot(authenticated_page, width=width)

        # Compare screenshots
        snapshot.assert_screenshot(baseline.as_posix(), current.as_posix())
```

**Key components:**

- Use `@pytest.mark.django_db` to enable database access
- Use `@pytest.mark.parametrize("width", [...])` to test multiple screen sizes
- Inject the `authenticated_page` fixture for browser automation
- Inject the `snapshot` fixture for screenshot management
- Use `get_or_create_baseline_screenshot()` to get the baseline (creates it if missing)
- Use `take_screenshot()` to capture the current state
- Use `assert_screenshot()` to compare them

### Running E2E Snapshot Tests

After building assets, you can use the dedicated E2E docker-compose stack to run snapshot tests:

```bash
# Start the test stack (database, chromium, and tests container)
docker compose -f docker-compose.tests.yml up -d

# Run all E2E snapshot tests inside the tests container
docker compose -f docker-compose.tests.yml exec tests uv run pytest sbomify/apps/<APP>/tests/e2e/

# Run a single E2E snapshot test (example)
docker compose -f docker-compose.tests.yml exec tests uv run pytest \
  sbomify/apps/<APP>/tests/e2e/test_your_page.py::TestYourPageSnapshot::test_your_page_snapshot[1920]
```

### Working with Snapshot Tests

**New Tests**
When you write a new snapshot test, it will automatically create baseline screenshots in the `__snapshots__` directory (located at `sbomify/apps/<APP_NAME>/tests/e2e/__snapshots__/`). Simply run the test and verify that the generated screenshots look correct.

**Existing Tests - Passing**
If the test already exists and passes, everything is working as expected. No action needed.

**Existing Tests - Failing**
If a test fails, check the `__diffs__` directory (located at `sbomify/apps/<APP_NAME>/tests/e2e/__diffs__/`) to see what changed. The diff images show the differences between the baseline and current screenshots.

**Updating Outdated Snapshots**
If the diff screenshot in `__diffs__` shows that the new visual state is correct (i.e., the baseline snapshot is outdated), you need to update the baseline:

1. Delete the outdated snapshot file from `__snapshots__`
2. Re-run the test - it will automatically recreate the baseline screenshot with the current state

**Example:**

```bash
# Delete outdated snapshot
rm sbomify/apps/<APP_NAME>/tests/e2e/__snapshots__/test_your_page_snapshot[1920].jpg

# Re-run the test to create new baseline
uv run pytest sbomify/apps/<APP_NAME>/tests/e2e/test_your_page.py::TestYourPageSnapshot::test_your_page_snapshot
```

For a real-world example, see `sbomify/apps/core/tests/e2e/test_dashboard.py`.

## Test Data Management

The application includes management commands to help set up and manage test data in your development environment:

```bash
# Create a test environment with sample SBOM data in one workspace
# (the flags keep their legacy team names for compatibility)
python manage.py create_test_sbom_environment --team-key=your_workspace_key

# Remove the test data of that workspace again
python manage.py create_test_sbom_environment --team-key=your_workspace_key --clean

# The same by workspace id
python manage.py cleanup_test_sbom_environment --team-id=your_workspace_id

# Preview what would be deleted (dry run)
python manage.py cleanup_test_sbom_environment --team-id=your_workspace_id --dry-run
```

These commands will:

1. Create test products and components
2. Load real SBOM data from test files (both SPDX and CycloneDX formats)
3. Set up proper relationships between all entities
4. Allow you to clean up test data when needed

The test data is grouped by source (e.g., hello-world and sbomify) rather than by format, so each component will have both SPDX and CycloneDX SBOMs attached to it.
