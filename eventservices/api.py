"""Role-specific loopback HTTP surface; transport work runs in the lifespan."""

import asyncio
import os
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .broker import Worker
from .models import CreateOrder, EventId, OrderId, ProtocolError, decode
from .store import Store, StoreError

UPLOAD_TIMEOUT = 3.0


class BodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        chunks = bytearray()
        frames = 0
        try:
            async with asyncio.timeout(UPLOAD_TIMEOUT):
                while True:
                    message = await receive()
                    if message.get("type") == "http.disconnect":
                        return
                    if message.get("type") != "http.request":
                        raise ValueError("invalid request event")
                    chunk = message.get("body", b"")
                    more = message.get("more_body", False)
                    if not isinstance(chunk, bytes) or type(more) is not bool:
                        raise ValueError("invalid request event")
                    frames += 1
                    if frames > 8193:
                        raise ValueError("too many request frames")
                    if len(chunks) + len(chunk) > 8192:
                        await JSONResponse({"error": {"code": "body_too_large"}}, status_code=413)(
                            scope, receive, send
                        )
                        return
                    chunks.extend(chunk)
                    if not more:
                        break
        except TimeoutError:
            await JSONResponse({"error": {"code": "upload_timeout"}}, status_code=408)(
                scope, receive, send
            )
            return
        except ValueError:
            await JSONResponse({"error": {"code": "invalid_request_event"}}, status_code=400)(
                scope, receive, send
            )
            return
        body = bytes(chunks)
        if body:
            try:
                decode(body)
            except ProtocolError:
                await JSONResponse({"error": {"code": "invalid_json"}}, status_code=422)(
                    scope, receive, send
                )
                return
        delivered = False

        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


def create_app(database, role, broker_url, broker_name, gate_fd=None, worker_factory=Worker):
    @asynccontextmanager
    async def lifespan(app):
        store = Store(database, role)
        worker = None
        task = None
        try:
            worker = worker_factory(store, broker_url, broker_name, gate_fd)
            app.state.store = store
            app.state.worker = worker
            task = asyncio.create_task(worker.run())
            app.state.background_task = task
            yield
        finally:
            try:
                if task is not None:
                    task.cancel()
                    with suppress(asyncio.CancelledError):
                        await task
            finally:
                try:
                    if worker is not None:
                        worker.gate.close()
                finally:
                    store.close()

    app = FastAPI(title=f"Project082 {role}", lifespan=lifespan)
    app.add_middleware(BodyLimit)

    @app.exception_handler(StoreError)
    async def store_error(_request, error):
        return JSONResponse(
            {"error": {"code": error.code, "message": str(error)}}, status_code=error.status
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request, error):
        return JSONResponse(
            {
                "error": {
                    "code": "invalid_request",
                    "fields": [
                        {"type": item["type"], "loc": list(item["loc"])}
                        for item in error.errors()[:5]
                    ],
                }
            },
            status_code=422,
        )

    @app.get("/health")
    def health(request: Request):
        worker = request.app.state.worker
        request.app.state.store.stats()
        error = worker.worker_error
        background = request.app.state.background_task
        task_state = "worker_stopped" if background.done() else None
        return {
            "service": role,
            "pid": os.getpid(),
            "database_ready": True,
            "broker_connected": worker.connected,
            "broker_server_id": worker.broker_server_id,
            "worker_error": error or task_state,
        }

    @app.get("/stats")
    def stats(request: Request):
        return {
            **request.app.state.store.stats(),
            "broker_connected": request.app.state.worker.connected,
        }

    if role == "order":

        @app.post("/orders")
        def create(value: CreateOrder, request: Request):
            result = request.app.state.store.create(value.model_dump())
            return JSONResponse(result, status_code=200 if result["replayed"] else 201)

    if role in ("order", "projection"):

        @app.get("/orders/{identifier}")
        def order(identifier: OrderId, request: Request):
            return request.app.state.store.get_order(identifier)

    if role == "inventory":

        @app.get("/stock")
        def stock(request: Request):
            return {"stock": request.app.state.store.stats()["stock"]}

        @app.get("/reservations/{identifier}")
        def reservation(identifier: OrderId, request: Request):
            return request.app.state.store.reservation(identifier)

    if role in ("inventory", "projection"):

        @app.get("/inbox/{identifier}")
        def inbox(identifier: EventId, request: Request):
            return request.app.state.store.inbox_entry(identifier)

        @app.get("/quarantine")
        def quarantine(request: Request):
            return request.app.state.store.quarantined()

    return app
