"""
Error Handler and Middleware Module for FastAPI
This module provides comprehensive error handling for FastAPI applications.
"""

from __future__ import annotations
from typing import Any, Dict, List, Optional, Union, Callable, Awaitable
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
import json
import logging
import traceback
import uuid
import inspect
from functools import wraps
from contextlib import asynccontextmanager
from collections import defaultdict
import time
from statistics import mean
from prometheus_client import Counter, Histogram, Gauge
import asyncio

# FastAPI imports
from fastapi import FastAPI, Request, Response, status, HTTPException
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import Message

# Import our error system
from error_system import (
    DomainException,
    ValidationException,
    EntityNotFoundException,
    BusinessRuleViolationException,
    UnauthorizedAccessException,
    ConcurrentModificationException,
    InfrastructureException,
    ExternalServiceException,
    ErrorAggregator,
    ErrorContext,
    ErrorDetail,
    ErrorSeverity,
    ErrorCategory,
    create_error_detail,
    ErrorReport
)

# ============ Configuration ============
@dataclass
class ErrorHandlerConfig:
    """Configuration for error handler"""
    
    # Logging settings
    log_errors: bool = True
    log_level: str = "INFO"
    log_format: str = "json"
    log_file: Optional[str] = "app_errors.log"
    
    # HTTP response settings
    include_error_id: bool = True
    include_stack_trace: bool = False
    include_context: bool = True
    hide_internal_details: bool = False  # Hide internal details in production
    
    # Error handling settings
    catch_unhandled: bool = True
    return_500_on_unhandled: bool = True
    max_error_details: int = 10
    
    # Performance settings
    enable_metrics: bool = True
    metrics_prefix: str = "app_errors"
    
    # Alerting settings
    alert_on_severity: List[ErrorSeverity] = field(
        default_factory=lambda: [ErrorSeverity.HIGH, ErrorSeverity.CRITICAL]
    )
    alert_webhook_url: Optional[str] = None
    
    # Rate limiting
    error_rate_limit: int = 100  # Max errors per minute per endpoint
    error_rate_window: int = 60  # Window in seconds
    
    @classmethod
    def for_development(cls) -> ErrorHandlerConfig:
        """Configuration for development environment"""
        return cls(
            include_stack_trace=True,
            hide_internal_details=False,
            log_level="DEBUG"
        )
    
    @classmethod
    def for_production(cls) -> ErrorHandlerConfig:
        """Configuration for production environment"""
        return cls(
            include_stack_trace=False,
            hide_internal_details=True,
            log_level="WARNING"
        )


# ============ Metrics Collector ============
class ErrorMetricsCollector:
    """Collects error metrics for monitoring"""
    
    def __init__(self, prefix: str = "app_errors"):
        self.prefix = prefix
        
        # Prometheus metrics
        self.error_counter = Counter(
            f'{prefix}_total',
            'Total number of errors',
            ['error_type', 'severity', 'endpoint', 'method']
        )
        
        self.error_rate = Gauge(
            f'{prefix}_rate',
            'Error rate per minute',
            ['endpoint']
        )
        
        self.response_time = Histogram(
            f'{prefix}_response_time_seconds',
            'Response time histogram',
            ['endpoint', 'status_code'],
            buckets=(0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 10.0)
        )
        
        self.active_requests = Gauge(
            f'{prefix}_active_requests',
            'Number of active requests',
            ['endpoint']
        )
        
        # Internal tracking
        self._error_timestamps: Dict[str, List[float]] = defaultdict(list)
        self._active_requests: Dict[str, int] = defaultdict(int)
        self._lock = asyncio.Lock()
    
    async def record_error(
        self,
        error: Exception,
        endpoint: str,
        method: str,
        severity: ErrorSeverity
    ) -> None:
        """Record an error occurrence"""
        error_type = error.__class__.__name__
        
        # Update Prometheus counter
        self.error_counter.labels(
            error_type=error_type,
            severity=str(severity),
            endpoint=endpoint,
            method=method
        ).inc()
        
        # Track error timestamps for rate calculation
        async with self._lock:
            current_time = time.time()
            endpoint_key = f"{method}:{endpoint}"
            
            # Clean old timestamps
            self._error_timestamps[endpoint_key] = [
                ts for ts in self._error_timestamps[endpoint_key]
                if current_time - ts < 300  # Keep last 5 minutes
            ]
            
            # Add new timestamp
            self._error_timestamps[endpoint_key].append(current_time)
            
            # Update error rate gauge
            recent_errors = [
                ts for ts in self._error_timestamps[endpoint_key]
                if current_time - ts < 60  # Last minute
            ]
            self.error_rate.labels(endpoint=endpoint_key).set(len(recent_errors))
    
    async def start_request(self, endpoint: str) -> None:
        """Record request start"""
        async with self._lock:
            self._active_requests[endpoint] += 1
            self.active_requests.labels(endpoint=endpoint).set(
                self._active_requests[endpoint]
            )
    
    async def end_request(
        self,
        endpoint: str,
        status_code: int,
        duration: float
    ) -> None:
        """Record request completion"""
        # Record response time
        self.response_time.labels(
            endpoint=endpoint,
            status_code=status_code
        ).observe(duration)
        
        # Update active requests
        async with self._lock:
            if endpoint in self._active_requests:
                self._active_requests[endpoint] -= 1
                if self._active_requests[endpoint] < 0:
                    self._active_requests[endpoint] = 0
                self.active_requests.labels(endpoint=endpoint).set(
                    self._active_requests[endpoint]
                )
    
    def get_error_rate(self, endpoint: str, method: str) -> float:
        """Get error rate for specific endpoint"""
        endpoint_key = f"{method}:{endpoint}"
        current_time = time.time()
        
        recent_errors = [
            ts for ts in self._error_timestamps.get(endpoint_key, [])
            if current_time - ts < 60  # Last minute
        ]
        
        return len(recent_errors)


# ============ HTTP Response Formatter ============
class HTTPErrorFormatter:
    """Formats errors for HTTP responses"""
    
    def __init__(self, config: ErrorHandlerConfig):
        self.config = config
    
    def format_error(
        self,
        error: Exception,
        status_code: int,
        request: Optional[Request] = None
    ) -> Dict[str, Any]:
        """Format error for HTTP response"""
        
        # Handle DomainException
        if isinstance(error, DomainException):
            return self._format_domain_exception(error, status_code, request)
        
        # Handle HTTPException
        elif isinstance(error, HTTPException):
            return self._format_http_exception(error, status_code, request)
        
        # Handle ValidationError (Pydantic)
        elif isinstance(error, ValidationError):
            return self._format_validation_error(error, status_code, request)
        
        # Handle RequestValidationError (FastAPI)
        elif isinstance(error, RequestValidationError):
            return self._format_request_validation_error(error, status_code, request)
        
        # Handle generic exceptions
        else:
            return self._format_generic_exception(error, status_code, request)
    
    def _format_domain_exception(
        self,
        error: DomainException,
        status_code: int,
        request: Optional[Request] = None
    ) -> Dict[str, Any]:
        """Format DomainException for HTTP response"""
        
        # Get error report
        report = error.to_error_report()
        
        # Base response
        response = {
            "error": {
                "message": error.message,
                "type": error.error_type,
                "status_code": status_code
            }
        }
        
        # Add error ID if configured
        if self.config.include_error_id:
            response["error"]["error_id"] = error.error_id
        
        # Add context if configured
        if self.config.include_context and request:
            response["error"]["path"] = request.url.path
            response["error"]["method"] = request.method
            response["error"]["timestamp"] = datetime.now(timezone.utc).isoformat()
        
        # Add details if any
        if error.details:
            details = [detail.to_dict() for detail in error.details]
            if self.config.max_error_details:
                details = details[:self.config.max_error_details]
            response["error"]["details"] = details
        
        # Add suggested action if available
        if error.suggested_action and not self.config.hide_internal_details:
            response["error"]["suggestion"] = error.suggested_action
        
        # Add stack trace if configured and not hiding internal details
        if (self.config.include_stack_trace and 
            error.stack_trace and 
            not self.config.hide_internal_details):
            response["error"]["stack_trace"] = error.stack_trace
        
        # Add documentation URL if available
        if error.documentation_url and not self.config.hide_internal_details:
            response["error"]["documentation"] = error.documentation_url
        
        return response
    
    def _format_http_exception(
        self,
        error: HTTPException,
        status_code: int,
        request: Optional[Request] = None
    ) -> Dict[str, Any]:
        """Format HTTPException for HTTP response"""
        response = {
            "error": {
                "message": error.detail,
                "type": error.__class__.__name__,
                "status_code": status_code
            }
        }
        
        if self.config.include_error_id:
            response["error"]["error_id"] = f"HTTP-{uuid.uuid4().hex[:8].upper()}"
        
        if request and self.config.include_context:
            response["error"]["path"] = request.url.path
            response["error"]["method"] = request.method
        
        return response
    
    def _format_validation_error(
        self,
        error: ValidationError,
        status_code: int,
        request: Optional[Request] = None
    ) -> Dict[str, Any]:
        """Format Pydantic ValidationError for HTTP response"""
        errors = []
        
        for err in error.errors():
            field = ".".join(str(loc) for loc in err.get("loc", []))
            msg = err.get("msg", "Validation error")
            error_type = err.get("type", "validation_error")
            
            errors.append({
                "field": field,
                "message": msg,
                "type": error_type,
                "value": err.get("input", None)
            })
        
        response = {
            "error": {
                "message": "Validation failed",
                "type": "ValidationError",
                "status_code": status_code,
                "details": errors[:self.config.max_error_details]
            }
        }
        
        if self.config.include_error_id:
            response["error"]["error_id"] = f"VAL-{uuid.uuid4().hex[:8].upper()}"
        
        return response
    
    def _format_request_validation_error(
        self,
        error: RequestValidationError,
        status_code: int,
        request: Optional[Request] = None
    ) -> Dict[str, Any]:
        """Format FastAPI RequestValidationError for HTTP response"""
        # This is similar to ValidationError but with different structure
        return self._format_validation_error(error, status_code, request)
    
    def _format_generic_exception(
        self,
        error: Exception,
        status_code: int,
        request: Optional[Request] = None
    ) -> Dict[str, Any]:
        """Format generic exception for HTTP response"""
        error_id = f"GEN-{uuid.uuid4().hex[:8].upper()}"
        
        response = {
            "error": {
                "message": "An unexpected error occurred",
                "type": error.__class__.__name__,
                "status_code": status_code
            }
        }
        
        if self.config.include_error_id:
            response["error"]["error_id"] = error_id
        
        # Only show detailed message in development
        if not self.config.hide_internal_details:
            response["error"]["internal_message"] = str(error)
        
        # Add minimal context
        if request and self.config.include_context:
            response["error"]["path"] = request.url.path
            response["error"]["method"] = request.method
        
        return response


# ============ Error Handler Middleware ============
class ErrorHandlerMiddleware(BaseHTTPMiddleware):
    """Middleware for handling errors and collecting metrics"""
    
    def __init__(
        self,
        app,
        config: ErrorHandlerConfig,
        metrics_collector: Optional[ErrorMetricsCollector] = None
    ):
        super().__init__(app)
        self.config = config
        self.metrics = metrics_collector or ErrorMetricsCollector(config.metrics_prefix)
        self.formatter = HTTPErrorFormatter(config)
        
        # Rate limiting storage
        self._error_counts: Dict[str, List[float]] = defaultdict(list)
        self._rate_limit_lock = asyncio.Lock()
    
    async def dispatch(self, request: Request, call_next) -> Response:
        """Process request and handle errors"""
        
        # Generate request ID if not present
        request_id = request.headers.get('X-Request-ID', str(uuid.uuid4()))
        request.state.request_id = request_id
        
        # Get endpoint identifier
        endpoint = request.url.path
        method = request.method
        
        # Record request start for metrics
        if self.config.enable_metrics:
            await self.metrics.start_request(endpoint)
        
        # Track timing
        start_time = time.time()
        response = None
        
        try:
            # Check rate limit before processing
            if await self._is_rate_limited(endpoint, method):
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many errors from this endpoint. Please try again later."
                )
            
            # Process request
            response = await call_next(request)
            
            # Calculate duration
            duration = time.time() - start_time
            
            # Record successful request metrics
            if self.config.enable_metrics:
                await self.metrics.end_request(
                    endpoint=endpoint,
                    status_code=response.status_code,
                    duration=duration
                )
            
            return response
            
        except Exception as exc:
            # Calculate duration
            duration = time.time() - start_time
            
            # Handle the exception
            response = await self._handle_exception(exc, request, endpoint, method)
            
            # Record error metrics
            if self.config.enable_metrics:
                await self._record_error_metrics(exc, endpoint, method, duration)
            
            return response
            
        finally:
            # Ensure request end is recorded even if something goes wrong
            if (response is None and self.config.enable_metrics):
                await self.metrics.end_request(
                    endpoint=endpoint,
                    status_code=500,
                    duration=time.time() - start_time
                )
    
    async def _handle_exception(
        self,
        exc: Exception,
        request: Request,
        endpoint: str,
        method: str
    ) -> Response:
        """Handle exception and return appropriate response"""
        
        # Determine status code
        status_code = self._get_status_code(exc)
        
        # Log the error
        if self.config.log_errors:
            await self._log_error(exc, request, status_code)
        
        # Send alert if needed
        if self._should_alert(exc):
            await self._send_alert(exc, request)
        
        # Format error response
        error_response = self.formatter.format_error(exc, status_code, request)
        
        # Create JSON response
        return JSONResponse(
            status_code=status_code,
            content=error_response,
            headers={
                "X-Request-ID": getattr(request.state, 'request_id', 'unknown'),
                "X-Error-Type": exc.__class__.__name__,
            }
        )
    
    async def _record_error_metrics(
        self,
        exc: Exception,
        endpoint: str,
        method: str,
        duration: float
    ) -> None:
        """Record error metrics"""
        
        # Determine severity
        if isinstance(exc, DomainException):
            severity = exc.severity
        elif isinstance(exc, HTTPException):
            if exc.status_code >= 500:
                severity = ErrorSeverity.HIGH
            else:
                severity = ErrorSeverity.MEDIUM
        else:
            severity = ErrorSeverity.HIGH
        
        # Record in metrics collector
        await self.metrics.record_error(exc, endpoint, method, severity)
        
        # Update endpoint metrics with error
        await self.metrics.end_request(
            endpoint=endpoint,
            status_code=self._get_status_code(exc),
            duration=duration
        )
    
    async def _log_error(
        self,
        exc: Exception,
        request: Request,
        status_code: int
    ) -> None:
        """Log error with context"""
        
        # Create logger
        logger = logging.getLogger("error_handler")
        
        # Prepare log data
        log_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "request_id": getattr(request.state, 'request_id', 'unknown'),
            "method": request.method,
            "path": request.url.path,
            "status_code": status_code,
            "error_type": exc.__class__.__name__,
            "error_message": str(exc),
            "client_ip": request.client.host if request.client else None,
            "user_agent": request.headers.get('user-agent'),
            "query_params": dict(request.query_params),
        }
        
        # Add exception-specific data
        if isinstance(exc, DomainException):
            log_data.update({
                "error_id": exc.error_id,
                "severity": str(exc.severity),
                "category": str(exc.category),
                "is_retryable": exc.is_retryable,
            })
        
        # Add headers (excluding sensitive ones)
        headers = dict(request.headers)
        sensitive_headers = ['authorization', 'cookie', 'set-cookie', 'password', 'token']
        for header in sensitive_headers:
            if header in headers:
                headers[header] = '***REDACTED***'
        
        log_data["headers"] = headers
        
        # Log based on severity
        if status_code >= 500:
            logger.error(json.dumps(log_data, default=str))
        elif status_code >= 400:
            logger.warning(json.dumps(log_data, default=str))
        else:
            logger.info(json.dumps(log_data, default=str))
    
    async def _send_alert(self, exc: Exception, request: Request) -> None:
        """Send alert for critical errors"""
        if not self.config.alert_webhook_url:
            return
        
        # Only send alerts for high severity errors
        if isinstance(exc, DomainException) and exc.severity in self.config.alert_on_severity:
            # In a real implementation, this would send to Slack, PagerDuty, etc.
            pass
    
    async def _is_rate_limited(self, endpoint: str, method: str) -> bool:
        """Check if endpoint is rate limited due to errors"""
        if not self.config.error_rate_limit:
            return False
        
        endpoint_key = f"{method}:{endpoint}"
        current_time = time.time()
        
        async with self._rate_limit_lock:
            # Clean old entries
            self._error_counts[endpoint_key] = [
                ts for ts in self._error_counts.get(endpoint_key, [])
                if current_time - ts < self.config.error_rate_window
            ]
            
            # Check if rate limit exceeded
            if len(self._error_counts[endpoint_key]) >= self.config.error_rate_limit:
                return True
            
            return False
    
    def _get_status_code(self, exc: Exception) -> int:
        """Determine HTTP status code from exception"""
        
        # DomainException mapping
        if isinstance(exc, DomainException):
            if isinstance(exc, ValidationException):
                return status.HTTP_422_UNPROCESSABLE_ENTITY
            elif isinstance(exc, EntityNotFoundException):
                return status.HTTP_404_NOT_FOUND
            elif isinstance(exc, UnauthorizedAccessException):
                return status.HTTP_403_FORBIDDEN
            elif isinstance(exc, BusinessRuleViolationException):
                return status.HTTP_409_CONFLICT
            elif isinstance(exc, ConcurrentModificationException):
                return status.HTTP_409_CONFLICT
            elif isinstance(exc, (InfrastructureException, ExternalServiceException)):
                return status.HTTP_503_SERVICE_UNAVAILABLE
            else:
                return status.HTTP_400_BAD_REQUEST
        
        # HTTPException
        elif isinstance(exc, HTTPException):
            return exc.status_code
        
        # Default to 500 for unhandled exceptions
        else:
            return status.HTTP_500_INTERNAL_SERVER_ERROR
    
    def _should_alert(self, exc: Exception) -> bool:
        """Determine if alert should be sent"""
        if isinstance(exc, DomainException):
            return exc.severity in self.config.alert_on_severity
        elif isinstance(exc, HTTPException):
            return exc.status_code >= 500
        else:
            return True


# ============ Request Context Middleware ============
class RequestContextMiddleware(BaseHTTPMiddleware):
    """Middleware to add context to requests for error tracking"""
    
    async def dispatch(self, request: Request, call_next) -> Response:
        """Add context to request state"""
        
        # Extract context from headers
        user_id = request.headers.get('X-User-ID')
        session_id = request.headers.get('X-Session-ID')
        correlation_id = request.headers.get('X-Correlation-ID')
        
        # Generate IDs if not provided
        request_id = request.headers.get('X-Request-ID', str(uuid.uuid4()))
        if not correlation_id:
            correlation_id = request_id
        
        # Store in request state
        request.state.user_id = user_id
        request.state.session_id = session_id
        request.state.correlation_id = correlation_id
        request.state.request_id = request_id
        
        # Add to response headers
        response = await call_next(request)
        response.headers['X-Request-ID'] = request_id
        response.headers['X-Correlation-ID'] = correlation_id
        
        return response


# ============ Error Handler Setup ============
def setup_error_handling(
    app: FastAPI,
    config: Optional[ErrorHandlerConfig] = None,
    enable_metrics: bool = True
) -> None:
    """Set up error handling for FastAPI application"""
    
    # Use default config if not provided
    if config is None:
        env = app.extra.get("environment", "production")
        if env == "development":
            config = ErrorHandlerConfig.for_development()
        else:
            config = ErrorHandlerConfig.for_production()
    
    # Create metrics collector
    metrics_collector = None
    if enable_metrics:
        metrics_collector = ErrorMetricsCollector(config.metrics_prefix)
    
    # Add middleware
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(
        ErrorHandlerMiddleware,
        config=config,
        metrics_collector=metrics_collector
    )
    
    # Add exception handlers
    _add_exception_handlers(app, config)
    
    # Add health check endpoint
    _add_health_check(app, metrics_collector)
    
    # Add metrics endpoint if enabled
    if enable_metrics:
        _add_metrics_endpoint(app)
    
    # Add startup event to log initialization
    @app.on_event("startup")
    async def startup_event():
        logger = logging.getLogger("error_handler")
        logger.info(f"Error handling initialized for {app.title}")
        logger.info(f"Environment: {app.extra.get('environment', 'unknown')}")
        logger.info(f"Error logging: {config.log_errors}")
        logger.info(f"Metrics enabled: {enable_metrics}")


def _add_exception_handlers(app: FastAPI, config: ErrorHandlerConfig) -> None:
    """Add exception handlers to FastAPI app"""
    
    # Handler for DomainException
    @app.exception_handler(DomainException)
    async def domain_exception_handler(request: Request, exc: DomainException):
        """Handle DomainException"""
        # Log the error
        if config.log_errors:
            exc.log(logging.getLogger("error_handler"))
        
        # Format response
        formatter = HTTPErrorFormatter(config)
        error_response = formatter.format_error(exc, status.HTTP_400_BAD_REQUEST, request)
        
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content=error_response,
            headers={
                "X-Request-ID": getattr(request.state, 'request_id', 'unknown'),
                "X-Error-ID": exc.error_id,
            }
        )
    
    # Handler for HTTPException
    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        """Handle HTTPException"""
        formatter = HTTPErrorFormatter(config)
        error_response = formatter.format_error(exc, exc.status_code, request)
        
        return JSONResponse(
            status_code=exc.status_code,
            content=error_response,
            headers={
                "X-Request-ID": getattr(request.state, 'request_id', 'unknown'),
            }
        )
    
    # Handler for RequestValidationError
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        """Handle validation errors"""
        formatter = HTTPErrorFormatter(config)
        error_response = formatter.format_error(
            exc, 
            status.HTTP_422_UNPROCESSABLE_ENTITY, 
            request
        )
        
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=error_response,
            headers={
                "X-Request-ID": getattr(request.state, 'request_id', 'unknown'),
            }
        )
    
    # Handler for generic exceptions (catch-all)
    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception):
        """Handle all other exceptions"""
        logger = logging.getLogger("error_handler")
        logger.error(f"Unhandled exception: {exc}", exc_info=True)
        
        formatter = HTTPErrorFormatter(config)
        error_response = formatter.format_error(
            exc, 
            status.HTTP_500_INTERNAL_SERVER_ERROR, 
            request
        )
        
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=error_response,
            headers={
                "X-Request-ID": getattr(request.state, 'request_id', 'unknown'),
            }
        )


def _add_health_check(app: FastAPI, metrics_collector: Optional[ErrorMetricsCollector] = None) -> None:
    """Add health check endpoint"""
    
    @app.get("/health", tags=["monitoring"])
    async def health_check():
        """Health check endpoint"""
        
        health_status = {
            "status": "healthy",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "service": app.title,
            "version": app.version if hasattr(app, 'version') else "unknown"
        }
        
        # Add metrics if available
        if metrics_collector:
            health_status["metrics"] = {
                "active_requests": metrics_collector._active_requests,
                "error_rates": {
                    endpoint: metrics_collector.get_error_rate(*endpoint.split(":"))
                    for endpoint in metrics_collector._error_timestamps.keys()
                }
            }
        
        return health_status
    
    @app.get("/health/live", tags=["monitoring"])
    async def liveness_probe():
        """Liveness probe for Kubernetes"""
        return {"status": "live"}
    
    @app.get("/health/ready", tags=["monitoring"])
    async def readiness_probe():
        """Readiness probe for Kubernetes"""
        return {"status": "ready"}


def _add_metrics_endpoint(app: FastAPI) -> None:
    """Add metrics endpoint for Prometheus"""
    try:
        from prometheus_client import generate_latest, CONTENT_TYPE_LATEST
        
        @app.get("/metrics", tags=["monitoring"])
        async def metrics():
            """Prometheus metrics endpoint"""
            return Response(
                content=generate_latest(),
                media_type=CONTENT_TYPE_LATEST
            )
    except ImportError:
        # prometheus_client not installed
        @app.get("/metrics", tags=["monitoring"])
        async def metrics_not_available():
            """Metrics endpoint not available"""
            return JSONResponse(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                content={
                    "error": {
                        "message": "Metrics not available. Install prometheus_client.",
                        "type": "FeatureNotAvailable"
                    }
                }
            )


# ============ Decorators for Error Handling ============
def error_handler(
    on_error: Optional[Callable[[Exception], Any]] = None,
    log_error: bool = True,
    raise_again: bool = False
):
    """
    Decorator for handling errors in specific functions
    
    Args:
        on_error: Callback function to handle the error
        log_error: Whether to log the error
        raise_again: Whether to re-raise the error after handling
    """
    def decorator(func):
        @wraps(func)
        async def async_wrapper(*args, **kwargs):
            try:
                return await func(*args, **kwargs)
            except Exception as exc:
                # Log error
                if log_error:
                    logger = logging.getLogger("error_handler")
                    logger.error(f"Error in {func.__name__}: {exc}", exc_info=True)
                
                # Call error handler if provided
                if on_error:
                    result = on_error(exc)
                    if result is not None:
                        return result
                
                # Re-raise if configured
                if raise_again:
                    raise
                
                # Return None or appropriate value
                return None
        
        @wraps(func)
        def sync_wrapper(*args, **kwargs):
            try:
                return func(*args, **kwargs)
            except Exception as exc:
                # Log error
                if log_error:
                    logger = logging.getLogger("error_handler")
                    logger.error(f"Error in {func.__name__}: {exc}", exc_info=True)
                
                # Call error handler if provided
                if on_error:
                    result = on_error(exc)
                    if result is not None:
                        return result
                
                # Re-raise if configured
                if raise_again:
                    raise
                
                # Return None or appropriate value
                return None
        
        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        else:
            return sync_wrapper
    
    return decorator


def retry_on_error(
    max_retries: int = 3,
    delay: float = 1.0,
    backoff_factor: float = 2.0,
    exceptions: Tuple[Type[Exception], ...] = (Exception,)
):
    """
    Decorator for retrying on error
    
    Args:
        max_retries: Maximum number of retry attempts
        delay: Initial delay between retries in seconds
        backoff_factor: Multiplier for delay on each retry
        exceptions: Tuple of exception types to retry on
    """
    def decorator(func):
        @wraps(func)
        async def async_wrapper(*args, **kwargs):
            last_exception = None
            current_delay = delay
            
            for attempt in range(max_retries + 1):
                try:
                    return await func(*args, **kwargs)
                except exceptions as exc:
                    last_exception = exc
                    
                    # Check if we should retry
                    if attempt < max_retries:
                        # Check if error is retryable
                        if isinstance(exc, DomainException) and not exc.is_retryable:
                            break
                        
                        # Log retry attempt
                        logger = logging.getLogger("error_handler")
                        logger.warning(
                            f"Retry attempt {attempt + 1}/{max_retries} "
                            f"for {func.__name__} after error: {exc}"
                        )
                        
                        # Wait before retry
                        await asyncio.sleep(current_delay)
                        
                        # Increase delay for next retry
                        current_delay *= backoff_factor
                    else:
                        break
            
            # All retries failed
            if last_exception:
                raise last_exception
        
        @wraps(func)
        def sync_wrapper(*args, **kwargs):
            last_exception = None
            current_delay = delay
            
            for attempt in range(max_retries + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions as exc:
                    last_exception = exc
                    
                    # Check if we should retry
                    if attempt < max_retries:
                        # Check if error is retryable
                        if isinstance(exc, DomainException) and not exc.is_retryable:
                            break
                        
                        # Log retry attempt
                        logger = logging.getLogger("error_handler")
                        logger.warning(
                            f"Retry attempt {attempt + 1}/{max_retries} "
                            f"for {func.__name__} after error: {exc}"
                        )
                        
                        # Wait before retry
                        import time
                        time.sleep(current_delay)
                        
                        # Increase delay for next retry
                        current_delay *= backoff_factor
                    else:
                        break
            
            # All retries failed
            if last_exception:
                raise last_exception
        
        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        else:
            return sync_wrapper
    
    return decorator


# ============ Example FastAPI Application ============
if __name__ == "__main__":
    """Example usage of the error handling system"""
    
    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler('fastapi_errors.log', encoding='utf-8')
        ]
    )
    
    # Create FastAPI app
    app = FastAPI(
        title="Example API with Error Handling",
        version="1.0.0",
        description="API demonstrating advanced error handling",
        docs_url="/docs",
        redoc_url="/redoc"
    )
    
    # Add extra info
    app.extra["environment"] = "development"
    
    # Setup CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    
    # Setup error handling
    config = ErrorHandlerConfig.for_development()
    setup_error_handling(app, config, enable_metrics=True)
    
    # Example endpoints
    @app.get("/")
    async def root():
        """Root endpoint"""
        return {
            "message": "Welcome to the Error Handling Demo API",
            "endpoints": [
                "/health",
                "/example/validation",
                "/example/not-found",
                "/example/error",
                "/metrics"
            ]
        }
    
    @app.get("/example/validation")
    async def validation_example(
        email: str = "invalid-email",
        age: int = -5
    ):
        """Example endpoint that raises validation error"""
        
        errors = []
        
        # Validate email
        if "@" not in email:
            errors.append(
                create_error_detail(
                    field="email",
                    message="Invalid email format",
                    value=email,
                    constraint="Must contain @ symbol"
                )
            )
        
        # Validate age
        if age < 0:
            errors.append(
                create_error_detail(
                    field="age",
                    message="Age cannot be negative",
                    value=age,
                    constraint="Must be >= 0"
                )
            )
        
        if errors:
            raise ValidationException(
                errors=errors,
                message="Request validation failed",
                context=ErrorContext.from_current_frame(
                    operation="validation_example",
                    metadata={"source": "example_api"}
                )
            )
        
        return {"email": email, "age": age}
    
    @app.get("/example/not-found/{item_id}")
    async def not_found_example(item_id: int):
        """Example endpoint that raises not found error"""
        raise EntityNotFoundException(
            entity_type="Item",
            entity_id=item_id,
            context=ErrorContext.from_current_frame(
                operation="get_item",
                user_id="example_user"
            )
        )
    
    @app.get("/example/error")
    @retry_on_error(max_retries=2, delay=0.5)
    async def error_example():
        """Example endpoint that might fail and retry"""
        import random
        
        # Simulate random failure
        if random.random() < 0.7:
            raise InfrastructureException(
                service_name="Database",
                error_type="ConnectionTimeout",
                is_retryable=True
            )
        
        return {"status": "success", "attempt": "final"}
    
    @app.get("/example/aggregated")
    async def aggregated_example():
        """Example endpoint that aggregates multiple errors"""
        errors = []
        
        try:
            # Simulate multiple operations that might fail
            raise ValidationException([
                create_error_detail(field="field1", message="Error 1")
            ])
        except ValidationException as e:
            errors.append(e)
        
        try:
            raise EntityNotFoundException(
                entity_type="User",
                entity_id=123
            )
        except EntityNotFoundException as e:
            errors.append(e)
        
        # Aggregate errors
        aggregated = ErrorAggregator.aggregate(
            errors,
            main_message="Multiple operations failed"
        )
        
        raise aggregated
    
    # Run the app
    import uvicorn
    print("=" * 70)
    print("FastAPI Error Handling Demo")
    print("=" * 70)
    print("Endpoints available:")
    print("  http://localhost:8000/")
    print("  http://localhost:8000/docs")
    print("  http://localhost:8000/health")
    print("  http://localhost:8000/example/validation?email=test&age=-1")
    print("  http://localhost:8000/example/not-found/123")
    print("  http://localhost:8000/example/error")
    print("  http://localhost:8000/example/aggregated")
    print("=" * 70)
    
    uvicorn.run(app, host="0.0.0.0", port=8000)