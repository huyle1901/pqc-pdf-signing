import asyncio
import json

import pytest

from pqc_sign.web.limits import BodyLimit


def _rule(method, path):
    return (10, "too big") if method == "POST" and path == "/p" else None


def _call(app, method="POST", path="/p", headers=(), chunks=(b"",), scope_type="http"):
    sent, queue = [], list(chunks)

    async def receive():
        if queue:
            body = queue.pop(0)
            return {"type": "http.request", "body": body, "more_body": bool(queue)}
        return {"type": "http.disconnect"}

    async def send(event):
        sent.append(event)

    scope = {"type": scope_type, "method": method, "path": path, "headers": list(headers)}
    asyncio.run(BodyLimit(app, _rule)(scope, receive, send))
    return sent


def _status(sent):
    return sent[0]["status"]


async def _echo(scope, receive, send):
    body = b""
    while True:
        event = await receive()
        body += event.get("body", b"")
        if not event.get("more_body"):
            break
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": body})


def test_small_body_passes_intact_in_chunks():
    sent = _call(_echo, chunks=(b"abcde", b"fghij"))
    assert _status(sent) == 200 and sent[1]["body"] == b"abcdefghij"


def test_declared_oversize_refused_before_reading():
    async def never(scope, receive, send):
        raise AssertionError("must not run")

    sent = _call(never, headers=[(b"content-length", b"11")])
    assert _status(sent) == 413 and json.loads(sent[1]["body"]) == {"error": "too big"}


def test_streamed_oversize_refused_and_app_aborted():
    sent = _call(_echo, chunks=(b"abcdef", b"ghijkl"))
    assert _status(sent) == 413 and len(sent) == 2  # the aborted app's output is dropped


def test_streamed_oversize_when_app_raises_on_disconnect():
    async def strict(scope, receive, send):
        await receive()
        if (await receive())["type"] == "http.disconnect":
            raise RuntimeError("client went away")

    sent = _call(strict, chunks=(b"abcdef", b"ghijkl"))
    assert _status(sent) == 413


def test_app_errors_without_refusal_propagate():
    async def broken(scope, receive, send):
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        _call(broken)


def test_response_already_started_is_left_alone():
    async def early(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await receive()
        await receive()
        await send({"type": "http.response.body", "body": b"ok"})

    sent = _call(early, chunks=(b"abcdef", b"ghijkl"))
    assert [e["type"] for e in sent] == ["http.response.start", "http.response.body"]
    assert _status(sent) == 200


def test_unlimited_routes_and_non_http_scopes_pass_through():
    assert _status(_call(_echo, method="GET", chunks=(b"x" * 50,))) == 200
    assert _status(_call(_echo, path="/other", chunks=(b"x" * 50,))) == 200
    seen = []

    async def lifespan(scope, receive, send):
        seen.append(scope["type"])

    _call(lifespan, scope_type="lifespan")
    assert seen == ["lifespan"]


def test_receive_after_refusal_keeps_reporting_disconnect():
    kinds = []

    async def greedy(scope, receive, send):
        for _ in range(4):
            kinds.append((await receive())["type"])

    _call(greedy, chunks=(b"abcdef", b"ghijkl"))
    assert kinds == ["http.request", "http.disconnect", "http.disconnect", "http.disconnect"]
