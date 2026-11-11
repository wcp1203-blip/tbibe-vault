"""Object storage behind the API service: an S3-compatible backend for
deployments and an in-memory one for tests."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol


@dataclass(frozen=True)
class ObjectInfo:
    key: str
    size: int
    last_modified: datetime


class Storage(Protocol):
    def put(self, key: str, data: bytes) -> None: ...

    def get(self, key: str) -> bytes | None: ...

    def list(self, prefix: str) -> list[ObjectInfo]: ...

    def check(self) -> None:
        """Raise unless the store can serve requests now."""
        ...


class MemoryStorage:
    def __init__(self) -> None:
        self._objects: dict[str, tuple[bytes, datetime]] = {}

    def put(self, key: str, data: bytes) -> None:
        self._objects[key] = (data, datetime.now(UTC))

    def get(self, key: str) -> bytes | None:
        entry = self._objects.get(key)
        return entry[0] if entry else None

    def list(self, prefix: str) -> list[ObjectInfo]:
        return [
            ObjectInfo(key=key, size=len(data), last_modified=modified)
            for key, (data, modified) in self._objects.items()
            if key.startswith(prefix)
        ]

    def check(self) -> None:
        pass


class S3Storage:
    """Any S3-compatible store. Credentials come from the standard
    AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY environment variables."""

    def __init__(self, bucket: str, endpoint_url: str | None = None) -> None:
        import boto3  # imported here so tests need not install it
        from botocore.config import Config

        self._bucket = bucket
        self._s3 = boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            region_name="us-east-1",
            config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 3}),
        )
        # For check(): one attempt and short timeouts, so a readiness probe
        # gets an answer within its own timeout instead of waiting out the
        # retries and botocore's 60 s defaults.
        self._probe = boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            region_name="us-east-1",
            config=Config(
                s3={"addressing_style": "path"},
                retries={"total_max_attempts": 1},
                connect_timeout=1,
                read_timeout=1,
            ),
        )

    def ensure_bucket(self) -> None:
        from botocore.exceptions import ClientError

        try:
            self._s3.head_bucket(Bucket=self._bucket)
        except ClientError:
            try:
                self._s3.create_bucket(Bucket=self._bucket)
            except ClientError as exc:
                # Another replica starting at the same time created it first.
                if exc.response["Error"]["Code"] not in (
                    "BucketAlreadyOwnedByYou",
                    "BucketAlreadyExists",
                ):
                    raise

    def check(self) -> None:
        """The store answers and the bucket exists. Creates the bucket when
        it is missing, so a replica started while the store was down, or
        before anything created it, becomes ready once the store is back."""
        from botocore.exceptions import ClientError

        try:
            self._probe.head_bucket(Bucket=self._bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("404", "NoSuchBucket"):
                raise
            self.ensure_bucket()

    def put(self, key: str, data: bytes) -> None:
        self._s3.put_object(Bucket=self._bucket, Key=key, Body=data)

    def get(self, key: str) -> bytes | None:
        from botocore.exceptions import ClientError

        try:
            return self._s3.get_object(Bucket=self._bucket, Key=key)["Body"].read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("NoSuchKey", "404"):
                return None
            raise

    def list(self, prefix: str) -> list[ObjectInfo]:
        objects: list[ObjectInfo] = []
        paginator = self._s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=self._bucket, Prefix=prefix):
            for item in page.get("Contents", []):
                objects.append(
                    ObjectInfo(
                        key=item["Key"], size=item["Size"], last_modified=item["LastModified"]
                    )
                )
        return objects
