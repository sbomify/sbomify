# Development setup

This page takes you from a clone to a running sbomify. The stack and the rules for
dependencies are in [DEVELOPER.md](../../DEVELOPER.md), the tests in
[testing.md](testing.md).

## Prerequisites

- Python 3.13+
- uv (Python package manager)
- Docker (for running PostgreSQL and SeaweedFS)
- Bun (for JavaScript development)

### Installing uv

- Install uv using the official installer:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

- Verify the installation:

```bash
uv --version
```

### Installing dependencies

- Install Python dependencies using uv:

```bash
# Install all dependencies including development dependencies
uv sync

# Run commands using uv
uv run python manage.py --help
```

- Install JavaScript dependencies using Bun:

```bash
bun install
```

## Start sbomify

For the development environment to work properly with Keycloak authentication, you must add the following entry to your `/etc/hosts` file:

```bash
127.0.0.1   keycloak
```

Start the development environment (recommended method):

```bash
./bin/developer_mode.sh build
./bin/developer_mode.sh start
```

Create a local admin account for the admin interface:

```bash
docker compose \
    -f docker-compose.yml \
    -f docker-compose.dev.yml exec \
    -e DJANGO_SUPERUSER_USERNAME=sbomifyadmin \
    -e DJANGO_SUPERUSER_PASSWORD=sbomifyadmin \
    -e DJANGO_SUPERUSER_EMAIL=admin@sbomify.com \
    sbomify-backend \
    uv run python manage.py createsuperuser --noinput
```

Access the application:

- Admin interface: `http://localhost:8000/admin`
- Main application: `http://localhost:8000`. Sign in with one of the
  [test users](#keycloak).

## Run Django outside Docker

- Start required services in Docker:

```bash
# Start both PostgreSQL and SeaweedFS
docker compose -f docker-compose.yml -f docker-compose.dev.yml up sbomify-db sbomify-s3 -d
```

- Install dependencies:

```bash
uv sync
bun install  # for JavaScript dependencies
```

- Run migrations:

```bash
uv run python manage.py migrate
```

- Start the development servers:

```bash
# In one terminal, start Django
uv run python manage.py runserver

# In another terminal, start Vite
bun run dev
```

## Settings

Set environment variables in your shell or in a Docker Compose override file.
Outside Docker, sbomify also reads a `.env` file. `.env.example` is a template.

### Development settings

When using `docker-compose.dev.yml`, the following development-specific environment variables are automatically configured:

- `LOCAL_DEV=True`: Enables local development mode, which allows Django to accept requests from any hostname (wildcards in `ALLOWED_HOSTS`). This is separate from `DEBUG` for security reasons - `LOCAL_DEV` should only be enabled on your local development machine, never in staging or production, even if `DEBUG` is temporarily enabled for troubleshooting.
- `DEBUG=True`: Enables Django debug mode
- `USE_VITE_DEV_SERVER=True`: Enables hot module reloading for frontend development

These variables are set in the `x-dev-env` anchor in `docker-compose.dev.yml` and are automatically applied to relevant services. Outside Docker, set them yourself.

### Keycloak

Keycloak handles the sign-in and is part of the Docker Compose environment. Its data is in the named volume `keycloak_data`.

Keycloak is automatically bootstrapped using the script at `bin/keycloak-bootstrap.sh` when you start the development environment with Docker Compose. This script uses environment variables (such as `KEYCLOAK_REALM`, `KEYCLOAK_CLIENT_ID`, `KEYCLOAK_ADMIN_USERNAME`, `KEYCLOAK_ADMIN_PASSWORD`, `KEYCLOAK_CLIENT_SECRET`, etc.) to configure the realm, client, and credentials. **You do not need to edit the script itself**. Just set the appropriate environment variables in your Docker Compose configuration to control the bootstrap process.

When running in development mode (using `docker-compose.dev.yml`), the bootstrap script automatically:

- **Disables SSL requirements** for easier local development
- **Creates test users** for authentication testing:
  - **John Doe** - Username: `jdoe`, Password: `foobar123`, Email: `jdoe@example.com`
  - **Steve Smith** - Username: `ssmith`, Password: `foobar123`, Email: `ssmith@example.com`

These development-specific configurations are controlled by the `KEYCLOAK_DEV_MODE` environment variable and are only applied when running the development Docker Compose stack.

Keycloak will be available at <http://keycloak:8080/>.

### S3 storage

The application uses S3-compatible storage for storing files and assets. In
development, we use SeaweedFS as a local S3 replacement.

- When running with Docker Compose, everything is configured automatically
- When running locally (Django outside Docker):
  - Make sure SeaweedFS is running via Docker:
    `docker compose -f docker-compose.yml -f docker-compose.dev.yml up sbomify-s3 -d`
  - Set `AWS_ENDPOINT_URL_S3=http://localhost:9000` in your environment variables
  - The buckets are created on startup: `sbomify-media`, `sbomify-sboms`, and
    `AWS_DOCUMENTS_STORAGE_BUCKET_NAME` if you set one

#### Storage buckets

The application uses separate S3 buckets for different types of content:

- **Media Bucket**: User avatars, workspace logos, and other media assets
- **SBOMs Bucket**: Software Bill of Materials files
- **Documents Bucket**: Document artifacts (specifications, manuals, reports, compliance documents, etc.)
  - If not configured separately, documents will use the SBOMs bucket automatically
  - For production, it's recommended to use a separate bucket for better organization and access control, see [the deployment guide](../deployment.md#a-separate-bucket-for-documents)

You can access the SeaweedFS admin UI at:

- `http://localhost:23646`
- No login required. Do not expose this port outside your machine.

The S3 credentials for development are `minioadmin`/`minioadmin`, set in
`bin/seaweedfs-s3.json`. If you change the bucket names, update the anonymous
read scope in that file to match.

## Frontend tooling

For frontend work, install [Bun](https://bun.sh):

```bash
curl -fsSL https://bun.sh/install | bash
```

In the project folder at the same level as `package.json`:

```bash
bun install
```

### Linting

For JavaScript/TypeScript linting:

```bash
# Check for linting issues (used in CI and can be run locally)
bun lint

# Fix linting issues automatically (local development only)
bun lint-fix
```

### Run vite dev server

```bash
bun run dev
```

## Pre-commit checks

The project uses pre-commit hooks to ensure code quality and consistency. The hooks check for:

- Code formatting (ruff-format)
- Python linting (ruff)
- Security issues (bandit)
- Markdown formatting
- TypeScript type checking
- JavaScript/TypeScript linting
- Merge conflicts
- Debug statements

To set up pre-commit:

- Install pre-commit hooks:

```bash
uv run pre-commit install
```

- Run pre-commit checks manually:

```bash
# Check all files
uv run pre-commit run --all-files

# Check staged files only
uv run pre-commit run
```
