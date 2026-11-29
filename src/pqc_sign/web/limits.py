"""Request-body size limit as a pure ASGI middleware.

One rule for every POST route: a declared ``Content-Length`` over the limit is refused with
413 before the body is read, and streamed bodies (no length, chunked) are counted as the
application reads them and refused as soon as the count passes the limit. Nothing is buffered.
"""

from __future__ import annotations

import json
from collections.abc import Callable

from starlette.types import ASGIApp, Message, Receive, Scope, Send

# (method, path) -> (limit in bytes, error text) or None when the route is not limited
LimitRule = Callable[[str, str], tuple[int, str] | None]


async def _refuse(send: Send, message: str) -> None:
    body = json.dumps({"error": message}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    await send({"type": "http.response.start", "status": 413, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class BodyLimit:
    def __init__(self, app: ASGIApp, rule: LimitRule):
        self.app = app
        self.rule = rule

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        limit = self.rule(scope["method"], scope["path"]) if scope["type"] == "http" else None
        if limit is None:
            await self.app(scope, receive, send)
            return
        max_bytes, message = limit
        declared = dict(scope["headers"]).get(b"content-length", b"")
        if declared.isdigit() and int(declared) > max_bytes:
            await _refuse(send, message)
            return

        seen = 0
        started = refused = False

        async def counting_receive() -> Message:
            nonlocal seen, refused
            event = await receive()
            if refused:
                return {"type": "http.disconnect"}
            if event["type"] == "http.request":
                seen += len(event.get("body", b""))
                if seen > max_bytes and not started:
                    refused = True
                    await _refuse(send, message)
                    return {"type": "http.disconnect"}
            return event

        async def guarded_send(event: Message) -> None:
            nonlocal started
            if refused:
                return  # the 413 is already out; drop whatever the aborted app tries to send
            if event["type"] == "http.response.start":
                started = True
            await send(event)

        try:
            await self.app(scope, counting_receive, guarded_send)
        except Exception:
            if not refused:
                raise
