import uuid
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from core.logging_config import get_logger

logger = get_logger("app")


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request_id = str(uuid.uuid4())
        request.state.request_id = request_id

        logger.info({
            "event": "request_received",
            "request_id": request_id,
            "method": request.method,
            "path": request.url.path,
            "client": request.client.host if request.client else None
        })

        response = await call_next(request)

        logger.info({
            "event": "response_sent",
            "request_id": request_id,
            "status_code": response.status_code
        })

        return response
