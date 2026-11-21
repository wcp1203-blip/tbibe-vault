"""Prometheus metrics shared by the three services (#48).

Every service counts its requests and their latency by route, method and
status code. The route label is the route's template (`/files/{file_id}`),
never the path a caller sent, and a path that matches no route is counted as
`unmatched`: no label can carry an identity or a file id, so the metrics do
not become another record of who fetched what and when.

The metrics are served on their own port (METRICS_PORT, default 9100), not
on the service's port 8000. The Gateway and the compose Nginx only ever
route to port 8000, so `/metrics` cannot be reached from outside; inside the
cluster the default-deny NetworkPolicy decides who may scrape it.
"""

from __future__ import annotations

import os
import time
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from fastapi import FastAPI
from prometheus_client import (
    CollectorRegistry,
    Counter,
    Histogram,
    ProcessCollector,
    generate_latest,
    start_http_server,
)

DEFAULT_PORT = 9100
UNMATCHED = "unmatched"

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class Metrics:
    """One registry per app, so tests and several apps in one process do not
    share counts."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        ProcessCollector(registry=self.registry)
        labels = ["route", "method", "status"]
        self.requests = Counter(
            "http_requests", "HTTP requests handled", labels, registry=self.registry
        )
        self.latency = Histogram(
            "http_request_duration_seconds",
            "Time from receiving a request to finishing its response",
            labels,
            registry=self.registry,
        )

    def counter(self, name: str, doc: str, labels: tuple[str, ...] = ()) -> Counter:
        return Counter(name, doc, labels, registry=self.registry)

    def render(self) -> bytes:
        return generate_latest(self.registry)

    def serve(self, port: int | None = None, addr: str = "0.0.0.0") -> int:
        """Serve /metrics on its own port, in a background thread. Returns
        the port, which is the one the OS picked if `port` is 0."""
        if port is None:
            port = int(os.environ.get("METRICS_PORT", DEFAULT_PORT))
        server, _ = start_http_server(port, addr=addr, registry=self.registry)
        return server.server_port

    def instrument(self, app: FastAPI) -> None:
        app.state.metrics = self
        app.add_middleware(_Middleware, metrics=self)


class _Middleware:
    def __init__(self, app: ASGIApp, metrics: Metrics) -> None:
        self.app = app
        self.metrics = metrics

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        start = time.perf_counter()
        status = 500  # what the client gets if the app raises before answering

        async def send_with_status(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, send_with_status)
        finally:
            # The router records the matched route in the scope.
            route = getattr(scope.get("route"), "path", None) or UNMATCHED
            labels = (route, scope["method"], str(status))
            self.metrics.requests.labels(*labels).inc()
            self.metrics.latency.labels(*labels).observe(time.perf_counter() - start)
