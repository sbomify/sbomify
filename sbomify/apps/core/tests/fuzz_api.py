"""Send generated requests to every v2 API operation except DELETE and fail on a server error.

Schemathesis reads the OpenAPI schema and builds valid and invalid requests from
it. The server runs on the test database, which pytest removes afterwards.

The file name keeps this out of the normal suite, because one run takes 15
minutes and needs the internet to fetch Schemathesis. Run it by path. The output
has the request for every error:

    uv run pytest -s sbomify/apps/core/tests/fuzz_api.py
"""

import os
import socket
import subprocess
from collections.abc import Iterator
from urllib.parse import urlparse

from django.conf import settings

from sbomify.apps.core.models import Component, Product, Release
from sbomify.apps.core.object_store import ObjectStoreClient

SCHEMATHESIS = "schemathesis==4.36.5"
REPORT = "/tmp/api-fuzz.json"


class MemoryStore(ObjectStoreClient):
    """The object storage of the run, so an upload works without an S3 server."""

    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}

    def put_object(self, bucket_name: str, key: str, data: bytes, content_type: str | None = None) -> None:
        self.objects[bucket_name, key] = data

    def get_object(self, bucket_name: str, key: str) -> bytes | None:
        return self.objects.get((bucket_name, key))

    def get_object_range(self, bucket_name: str, key: str, start: int, length: int) -> bytes | None:
        data = self.get_object(bucket_name, key)
        return None if data is None else data[start : start + length]

    def get_object_prefix(self, bucket_name: str, key: str, length: int) -> bytes | None:
        return self.get_object_range(bucket_name, key, 0, length)

    def delete_object(self, bucket_name: str, key: str) -> None:
        self.objects.pop((bucket_name, key), None)

    def delete_objects(self, bucket_name: str, keys: list[str]) -> None:
        for key in keys:
            self.delete_object(bucket_name, key)

    def list_objects(self, bucket_name: str, prefix: str) -> list[str]:
        return list(self.iter_objects(bucket_name, prefix))

    def iter_objects(self, bucket_name: str, prefix: str) -> Iterator[str]:
        return iter([key for bucket, key in self.objects if bucket == bucket_name and key.startswith(prefix)])

    def object_exists(self, bucket_name: str, key: str) -> bool:
        return (bucket_name, key) in self.objects

    def object_size(self, bucket_name: str, key: str) -> int | None:
        data = self.get_object(bucket_name, key)
        return None if data is None else len(data)

    def upload_file(self, bucket_name: str, file_path: str, key: str) -> None:
        raise NotImplementedError

    def download_file(self, bucket_name: str, key: str, file_path: str) -> None:
        raise NotImplementedError

    def generate_presigned_url(
        self, bucket_name: str, key: str, expires_in: int = 3600, response_headers: dict[str, str] | None = None
    ) -> str:
        return f"http://test-s3.localhost/{bucket_name}/{key}"

    def close(self) -> None:
        pass


def test_no_request_causes_a_server_error(
    live_server, authenticated_api_client, team_with_business_plan, mocker, tmp_path
):
    mocker.patch("sbomify.apps.core.object_store._create_store", return_value=MemoryStore())

    # Generated requests name random servers. None of them is contacted.
    getaddrinfo = socket.getaddrinfo
    redis_host = urlparse(settings.REDIS_URL).hostname

    def only_redis(host, *args, **kwargs):
        if host != redis_host:
            raise socket.gaierror(f"{host} is not part of the test stack")
        return getaddrinfo(host, *args, **kwargs)

    mocker.patch("socket.getaddrinfo", side_effect=only_redis)

    workspace = team_with_business_plan
    product = Product.objects.create(name="Fuzz product", team=workspace)
    component = Component.objects.create(name="Fuzz component", team=workspace)
    product.components.add(component)
    release = Release.objects.create(name="1.0", product=product)

    # A random id ends in a 404 before it reaches most of the code. 502 is the
    # right answer when a server that the request names cannot be reached.
    config = tmp_path / "schemathesis.toml"
    config.write_text(f"""
[parameters]
"path.workspace_key" = "{workspace.key}"
"path.product_id" = "{product.pk}"
"path.component_id" = "{component.pk}"
"path.release_id" = "{release.pk}"

[checks.not_a_server_error]
expected-statuses = ["2xx", "3xx", "4xx", 502]
""")
    # The server refuses an IP address in the Host header.
    url = live_server.url.replace("0.0.0.0", "localhost")
    _, token = authenticated_api_client
    command = ["uvx", "--from", SCHEMATHESIS, "schemathesis", "--config-file", str(config)]
    command += ["run", f"{url}/api/v2/openapi.json", "--header", f"Authorization: Bearer {token.encoded_token}"]
    command += ["--checks", "not_a_server_error", "--continue-on-failure", "--warnings", "off"]
    # The coverage phase needs more time than the whole run to prepare its
    # requests for a schema of this size. DELETE would remove the objects above.
    command += ["--phases", "fuzzing,stateful", "--exclude-method", "DELETE"]
    command += ["--max-time", os.environ.get("FUZZ_SECONDS", "900")]
    command += ["--report", "json", "--report-json-path", REPORT]
    assert subprocess.run(command, cwd=tmp_path).returncode == 0
