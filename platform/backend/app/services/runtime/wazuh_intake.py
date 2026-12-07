"""Bound request memory before JSON decoding on the authenticated Wazuh ingress."""

from threading import BoundedSemaphore

from starlette.responses import JSONResponse


class WazuhIntakeLimit:
    def __init__(self, app, *, max_bytes=4 * 1024 * 1024, max_requests=16):
        self.app = app
        self.max_bytes = max_bytes
        self.slots = BoundedSemaphore(max_requests)

    async def __call__(self, scope, receive, send):
        if not (
            scope["type"] == "http" and scope["method"] == "POST"
            and scope["path"].rstrip("/") == "/api/v1/integrations/wazuh/alerts"
        ):
            await self.app(scope, receive, send)
            return
        if not self.slots.acquire(blocking=False):
            response = JSONResponse({"detail": "Wazuh intake is busy."}, status_code=503,
                                    headers={"Retry-After": "2"})
            await response(scope, receive, send)
            return
        try:
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > self.max_bytes:
                    response = JSONResponse({"detail": "Wazuh alert exceeds the maximum receipt size."},
                                            status_code=413)
                    await response(scope, receive, send)
                    return
                body.extend(chunk)
                if not message.get("more_body"):
                    break

            packet = {"type": "http.request", "body": bytes(body), "more_body": False}
            del body

            async def replay():
                nonlocal packet
                if packet is not None:
                    request, packet = packet, None
                    return request
                return await receive()

            await self.app(scope, replay, send)
        finally:
            self.slots.release()
