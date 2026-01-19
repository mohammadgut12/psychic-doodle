"""
Advanced Error Handling System
Enterprise-grade error management system with comprehensive features
"""

from __future__ import annotations
from typing import Any, Dict, List, Optional, Union, Set, Tuple, Type, Callable, Iterator
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
from enum import Enum, auto
import json
import logging
import traceback
import uuid
from functools import wraps, lru_cache
from contextlib import contextmanager
from collections import defaultdict, deque
import inspect
import threading
import sys
import socket
import os
from abc import ABC, abstractmethod

# Configure logging
logger = logging.getLogger(__name__)

# ============ Enums ============
class ErrorSeverity(Enum):
    """Error severity levels"""
    LOW = auto()        # Low importance (e.g., warning)
    MEDIUM = auto()     # Normal error
    HIGH = auto()       # Important error
    CRITICAL = auto()   # Critical error
    
    def __str__(self) -> str:
        return self.name
    
    @classmethod
    def from_string(cls, value: str) -> ErrorSeverity:
        """Convert string to enum"""
        try:
            return cls[value.upper()]
        except KeyError:
            return cls.MEDIUM
    
    def __lt__(self, other: ErrorSeverity) -> bool:
        if not isinstance(other, ErrorSeverity):
            return NotImplemented
        severity_order = {ErrorSeverity.LOW: 1, ErrorSeverity.MEDIUM: 2, 
                         ErrorSeverity.HIGH: 3, ErrorSeverity.CRITICAL: 4}
        return severity_order[self] < severity_order[other]
    
    def __le__(self, other: ErrorSeverity) -> bool:
        return self.__lt__(other) or self == other
    
    def __gt__(self, other: ErrorSeverity) -> bool:
        if not isinstance(other, ErrorSeverity):
            return NotImplemented
        severity_order = {ErrorSeverity.LOW: 1, ErrorSeverity.MEDIUM: 2, 
                         ErrorSeverity.HIGH: 3, ErrorSeverity.CRITICAL: 4}
        return severity_order[self] > severity_order[other]
    
    def __ge__(self, other: ErrorSeverity) -> bool:
        return self.__gt__(other) or self == other
    
    @property
    def log_level(self) -> int:
        """Map severity to log level"""
        mapping = {
            ErrorSeverity.LOW: logging.WARNING,
            ErrorSeverity.MEDIUM: logging.WARNING,
            ErrorSeverity.HIGH: logging.ERROR,
            ErrorSeverity.CRITICAL: logging.CRITICAL
        }
        return mapping.get(self, logging.ERROR)
    
    @property
    def emoji(self) -> str:
        """Get emoji for severity"""
        return {
            ErrorSeverity.LOW: "🟡",
            ErrorSeverity.MEDIUM: "🟠",
            ErrorSeverity.HIGH: "🔴",
            ErrorSeverity.CRITICAL: "💀"
        }.get(self, "⚪")


class ErrorCategory(Enum):
    """Error categories"""
    VALIDATION = "VALIDATION"
    BUSINESS = "BUSINESS"
    DOMAIN = "DOMAIN"
    INFRASTRUCTURE = "INFRASTRUCTURE"
    SECURITY = "SECURITY"
    INTEGRATION = "INTEGRATION"
    SYSTEM = "SYSTEM"
    DATA = "DATA"
    CONFIGURATION = "CONFIGURATION"
    NETWORK = "NETWORK"
    TIMEOUT = "TIMEOUT"
    EXTERNAL = "EXTERNAL"
    UNKNOWN = "UNKNOWN"
    
    def __str__(self) -> str:
        return self.value


class ErrorCode:
    """Standard error codes"""
    # Validation errors
    VALIDATION_FAILED = "VAL_001"
    REQUIRED_FIELD = "VAL_002"
    INVALID_FORMAT = "VAL_003"
    OUT_OF_RANGE = "VAL_004"
    DUPLICATE_VALUE = "VAL_005"
    
    # Domain errors
    ENTITY_NOT_FOUND = "DOM_001"
    ENTITY_CONFLICT = "DOM_002"
    BUSINESS_RULE_VIOLATION = "DOM_003"
    STATE_TRANSITION_INVALID = "DOM_004"
    
    # Security errors
    UNAUTHORIZED = "SEC_001"
    FORBIDDEN = "SEC_002"
    INVALID_TOKEN = "SEC_003"
    AUTHENTICATION_FAILED = "SEC_004"
    
    # System errors
    INTERNAL_ERROR = "SYS_001"
    EXTERNAL_SERVICE_ERROR = "SYS_002"
    DATABASE_ERROR = "SYS_003"
    NETWORK_ERROR = "SYS_004"
    
    @classmethod
    def get_category(cls, code: str) -> ErrorCategory:
        """Get category from error code"""
        prefix = code.split('_')[0] if '_' in code else code[:3]
        mapping = {
            'VAL': ErrorCategory.VALIDATION,
            'DOM': ErrorCategory.DOMAIN,
            'SEC': ErrorCategory.SECURITY,
            'SYS': ErrorCategory.SYSTEM,
            'INT': ErrorCategory.INTEGRATION,
            'INF': ErrorCategory.INFRASTRUCTURE,
            'DAT': ErrorCategory.DATA,
            'CON': ErrorCategory.CONFIGURATION,
            'NET': ErrorCategory.NETWORK,
            'TIM': ErrorCategory.TIMEOUT,
            'EXT': ErrorCategory.EXTERNAL
        }
        return mapping.get(prefix, ErrorCategory.UNKNOWN)


class EntityStatus(Enum):
    """Entity status"""
    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"
    PENDING = "PENDING"
    DELETED = "DELETED"
    ARCHIVED = "ARCHIVED"
    LOCKED = "LOCKED"
    SUSPENDED = "SUSPENDED"
    
    def __str__(self) -> str:
        return self.value


# ============ Data Classes ============
@dataclass(frozen=True)
class SearchCriteria:
    """Search criteria"""
    filters: Dict[str, Any] = field(default_factory=dict)
    sort_by: Optional[str] = None
    sort_order: str = "asc"
    page: int = 1
    page_size: int = 50
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
    
    @property
    def offset(self) -> int:
        """Calculate offset for pagination"""
        return (self.page - 1) * self.page_size
    
    def with_filters(self, **filters) -> SearchCriteria:
        """Create new criteria with additional filters"""
        new_filters = self.filters.copy()
        new_filters.update(filters)
        return SearchCriteria(
            filters=new_filters,
            sort_by=self.sort_by,
            sort_order=self.sort_order,
            page=self.page,
            page_size=self.page_size
        )


@dataclass(frozen=True)
class ErrorDetail:
    """Error details"""
    field: Optional[str] = None
    message: str = ""
    code: Optional[str] = None
    value: Any = None
    constraint: Any = None
    path: Optional[str] = None
    suggestion: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    @classmethod
    def create(
        cls,
        field: Optional[str] = None,
        message: str = "",
        code: Optional[str] = None,
        value: Any = None,
        constraint: Any = None,
        path: Optional[str] = None,
        suggestion: Optional[str] = None,
        **metadata
    ) -> ErrorDetail:
        """Factory method for creating ErrorDetail"""
        return cls(
            field=field,
            message=message,
            code=code,
            value=value,
            constraint=constraint,
            path=path,
            suggestion=suggestion,
            metadata=metadata
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        result = {"message": self.message}
        
        if self.field:
            result["field"] = self.field
        if self.code:
            result["code"] = self.code
        if self.value is not None:
            try:
                result["value"] = str(self.value)
            except:
                result["value"] = "<unserializable>"
        if self.constraint is not None:
            result["constraint"] = str(self.constraint)
        if self.path:
            result["path"] = self.path
        if self.suggestion:
            result["suggestion"] = self.suggestion
        if self.metadata:
            result["metadata"] = self.metadata
        
        return result
    
    def __str__(self) -> str:
        parts = []
        if self.field:
            parts.append(f"field: {self.field}")
        if self.code:
            parts.append(f"code: {self.code}")
        parts.append(f"message: {self.message}")
        if self.value is not None:
            parts.append(f"value: {self.value}")
        
        return f"ErrorDetail({', '.join(parts)})"


@dataclass
class ErrorContext:
    """Error context"""
    operation: str
    module: str = "unknown"
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    request_id: Optional[str] = None
    correlation_id: Optional[str] = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    duration_ms: Optional[float] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    stack_trace: Optional[str] = None
    previous_error_id: Optional[str] = None
    environment: str = "production"
    service_name: Optional[str] = None
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    
    def __post_init__(self):
        """Initialize hostname and IP if not provided"""
        if not self.hostname:
            try:
                self.hostname = socket.gethostname()
            except:
                self.hostname = "unknown"
        
        if not self.ip_address:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                self.ip_address = s.getsockname()[0]
            except:
                self.ip_address = "unknown"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        result = {
            "operation": self.operation,
            "module": self.module,
            "timestamp": self.timestamp.isoformat(),
            "environment": self.environment,
            "hostname": self.hostname,
            "ip_address": self.ip_address
        }
        
        optional_fields = [
            ("user_id", self.user_id),
            ("session_id", self.session_id),
            ("request_id", self.request_id),
            ("correlation_id", self.correlation_id),
            ("duration_ms", self.duration_ms),
            ("stack_trace", self.stack_trace),
            ("previous_error_id", self.previous_error_id),
            ("service_name", self.service_name)
        ]
        
        for field_name, value in optional_fields:
            if value is not None:
                result[field_name] = value
        
        if self.metadata:
            result["metadata"] = self.metadata
        
        return result
    
    def with_metadata(self, **kwargs) -> ErrorContext:
        """Add metadata to context"""
        new_metadata = self.metadata.copy()
        new_metadata.update(kwargs)
        return ErrorContext(
            operation=self.operation,
            module=self.module,
            user_id=self.user_id,
            session_id=self.session_id,
            request_id=self.request_id,
            correlation_id=self.correlation_id,
            timestamp=self.timestamp,
            duration_ms=self.duration_ms,
            metadata=new_metadata,
            stack_trace=self.stack_trace,
            previous_error_id=self.previous_error_id,
            environment=self.environment,
            service_name=self.service_name,
            hostname=self.hostname,
            ip_address=self.ip_address
        )
    
    @classmethod
    def from_current_frame(
        cls,
        operation: str,
        module_depth: int = 2,
        **kwargs
    ) -> ErrorContext:
        """Create context from current stack frame"""
        try:
            frame = inspect.currentframe()
            for _ in range(module_depth):
                if frame is None:
                    break
                frame = frame.f_back
            
            if frame:
                module = frame.f_globals.get('__name__', 'unknown')
            else:
                module = "unknown"
        except Exception:
            module = "unknown"
        
        return cls(operation=operation, module=module, **kwargs)


@dataclass
class ErrorReport:
    """Complete error report"""
    error_id: str
    error_type: str
    message: str
    details: List[ErrorDetail]
    context: ErrorContext
    severity: ErrorSeverity
    category: ErrorCategory
    code: Optional[str] = None
    is_retryable: bool = False
    retry_after_seconds: Optional[int] = None
    suggested_action: Optional[str] = None
    documentation_url: Optional[str] = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: Optional[datetime] = None
    
    def __post_init__(self):
        """Set default expiry if not provided"""
        if self.expires_at is None:
            self.expires_at = self.timestamp + timedelta(days=30)
    
    def to_dict(self, include_stack_trace: bool = True) -> Dict[str, Any]:
        """Convert to dictionary"""
        result = {
            "error_id": self.error_id,
            "error_type": self.error_type,
            "message": self.message,
            "severity": str(self.severity),
            "category": str(self.category),
            "timestamp": self.timestamp.isoformat(),
            "is_retryable": self.is_retryable,
            "details": [detail.to_dict() for detail in self.details],
            "context": self.context.to_dict()
        }
        
        if self.code:
            result["code"] = self.code
        if self.retry_after_seconds:
            result["retry_after_seconds"] = self.retry_after_seconds
        if self.suggested_action:
            result["suggested_action"] = self.suggested_action
        if self.documentation_url:
            result["documentation_url"] = self.documentation_url
        if self.expires_at:
            result["expires_at"] = self.expires_at.isoformat()
        
        # Handle stack trace inclusion
        if not include_stack_trace and "stack_trace" in result["context"]:
            result["context"]["stack_trace"] = None
        
        return result
    
    def to_json(self, indent: Optional[int] = 2, include_stack_trace: bool = True) -> str:
        """Convert to JSON"""
        return json.dumps(
            self.to_dict(include_stack_trace=include_stack_trace),
            ensure_ascii=False,
            indent=indent,
            default=str
        )
    
    def log(self, logger: logging.Logger) -> None:
        """Log error"""
        log_level = self.severity.log_level
        
        log_message = (
            f"{self.severity.emoji} {self.error_type}: {self.message} | "
            f"ID: {self.error_id} | "
            f"Severity: {self.severity} | "
            f"Category: {self.category}"
        )
        
        extra = {
            'error_id': self.error_id,
            'error_type': self.error_type,
            'severity': str(self.severity),
            'category': str(self.category),
            'operation': self.context.operation,
            'module': self.context.module,
            'user_id': self.context.user_id,
            'retryable': self.is_retryable,
            'error_details': [d.to_dict() for d in self.details],
            'timestamp': self.timestamp.isoformat()
        }
        
        if self.severity in [ErrorSeverity.HIGH, ErrorSeverity.CRITICAL]:
            logger.log(log_level, log_message, extra=extra, exc_info=True)
        else:
            logger.log(log_level, log_message, extra=extra)
    
    @property
    def should_alert(self) -> bool:
        """Should trigger alert?"""
        return self.severity in [ErrorSeverity.HIGH, ErrorSeverity.CRITICAL]


# ============ Base Exception Classes ============
class DomainException(Exception):
    """Base class for domain exceptions"""
    
    def __init__(
        self,
        message: str,
        details: Optional[List[ErrorDetail]] = None,
        context: Optional[ErrorContext] = None,
        severity: ErrorSeverity = ErrorSeverity.MEDIUM,
        category: Optional[ErrorCategory] = None,
        code: Optional[str] = None,
        is_retryable: bool = False,
        retry_after_seconds: Optional[int] = None,
        suggested_action: Optional[str] = None,
        documentation_url: Optional[str] = None,
        error_id: Optional[str] = None,
        cause: Optional[Exception] = None
    ):
        # Call parent constructor first
        super().__init__(message)
        
        self._message = message  # Store as private attribute
        self.details = details or []
        self.context = context or ErrorContext(operation="unknown", module="unknown")
        self.severity = severity
        self.category = category or ErrorCategory.DOMAIN
        self.code = code
        self.is_retryable = is_retryable
        self.retry_after_seconds = retry_after_seconds
        self.suggested_action = suggested_action
        self.documentation_url = documentation_url
        self.error_id = error_id or self._generate_error_id()
        self.timestamp = datetime.now(timezone.utc)
        self.cause = cause
        
        # Capture stack trace
        self.stack_trace = traceback.format_exc()
        self.context.stack_trace = self.stack_trace
        
        if cause and self.context.previous_error_id is None:
            if hasattr(cause, 'error_id'):
                self.context.previous_error_id = cause.error_id
    
    def _generate_error_id(self) -> str:
        """Generate unique error ID"""
        prefix = f"{self.category.value[:3]}-{self.severity.name[:1]}"
        return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"
    
    @property
    def message(self) -> str:
        """Get error message"""
        return self._message
    
    @property
    def error_type(self) -> str:
        """Error type (class name)"""
        return self.__class__.__name__
    
    def to_error_report(self) -> ErrorReport:
        """Convert to error report"""
        return ErrorReport(
            error_id=self.error_id,
            error_type=self.error_type,
            message=self._message,
            details=self.details,
            context=self.context,
            severity=self.severity,
            category=self.category,
            code=self.code,
            is_retryable=self.is_retryable,
            retry_after_seconds=self.retry_after_seconds,
            suggested_action=self.suggested_action,
            documentation_url=self.documentation_url,
            timestamp=self.timestamp
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return self.to_error_report().to_dict()
    
    def to_json(self) -> str:
        """Convert to JSON"""
        return self.to_error_report().to_json()
    
    def log(self, logger: logging.Logger) -> None:
        """Log the error"""
        self.to_error_report().log(logger)
    
    def with_context(self, **context_updates) -> DomainException:
        """Create copy with updated context"""
        # Create new context with updates
        new_context = ErrorContext(
            operation=context_updates.get('operation', self.context.operation),
            module=context_updates.get('module', self.context.module),
            user_id=context_updates.get('user_id', self.context.user_id),
            session_id=context_updates.get('session_id', self.context.session_id),
            request_id=context_updates.get('request_id', self.context.request_id),
            correlation_id=context_updates.get('correlation_id', self.context.correlation_id),
            timestamp=self.context.timestamp,
            duration_ms=context_updates.get('duration_ms', self.context.duration_ms),
            metadata={**self.context.metadata, **context_updates.get('metadata', {})},
            stack_trace=self.context.stack_trace,
            previous_error_id=self.context.previous_error_id,
            environment=context_updates.get('environment', self.context.environment),
            service_name=context_updates.get('service_name', self.context.service_name),
            hostname=self.context.hostname,
            ip_address=self.context.ip_address
        )
        
        # Create new exception instance
        return self.__class__(
            message=self._message,
            details=self.details.copy(),
            context=new_context,
            severity=self.severity,
            category=self.category,
            code=self.code,
            is_retryable=self.is_retryable,
            retry_after_seconds=self.retry_after_seconds,
            suggested_action=self.suggested_action,
            documentation_url=self.documentation_url,
            error_id=self.error_id,
            cause=self.cause
        )
    
    def add_detail(self, detail: ErrorDetail) -> DomainException:
        """Add error detail"""
        self.details.append(detail)
        return self
    
    def __str__(self) -> str:
        """String representation"""
        details_str = ""
        if self.details:
            details_str = " | Details: " + ", ".join([d.message for d in self.details if d.message])
        
        cause_str = ""
        if self.cause:
            cause_str = f" | Caused by: {type(self.cause).__name__}: {str(self.cause)}"
        
        return f"{self.severity.emoji} {self.error_type}: {self._message} (ID: {self.error_id}){details_str}{cause_str}"


# ============ Concrete Exception Classes ============
class EntityNotFoundException(DomainException):
    """Entity not found error"""
    
    def __init__(
        self,
        entity_type: str,
        entity_id: Any,
        search_criteria: Optional[Dict[str, Any]] = None,
        details: Optional[List[ErrorDetail]] = None,
        context: Optional[ErrorContext] = None,
        severity: ErrorSeverity = ErrorSeverity.MEDIUM
    ):
        self.entity_type = entity_type
        self.entity_id = entity_id
        self.search_criteria = search_criteria or {}
        
        # Create error details
        base_details = details or []
        base_details.insert(0, ErrorDetail.create(
            field="entity_id",
            message=f"{entity_type} with ID '{entity_id}' not found",
            value=entity_id,
            code=ErrorCode.ENTITY_NOT_FOUND,
            suggestion=f"Check if the {entity_type.lower()} exists or verify the ID"
        ))
        
        if search_criteria:
            base_details.append(ErrorDetail.create(
                message=f"Search criteria: {search_criteria}",
                metadata={"search_criteria": search_criteria}
            ))
        
        message = f"{entity_type} not found"
        if entity_id:
            message += f" (ID: {entity_id})"
        
        super().__init__(
            message=message,
            details=base_details,
            context=context,
            severity=severity,
            category=ErrorCategory.DOMAIN,
            code=ErrorCode.ENTITY_NOT_FOUND,
            is_retryable=False,
            suggested_action=f"Verify the {entity_type.lower()} ID or search criteria",
            documentation_url=f"/docs/errors/entity-not-found#{entity_type.lower()}"
        )


class ValidationException(DomainException):
    """Validation error"""
    
    def __init__(
        self,
        errors: List[ErrorDetail],
        message: str = "Validation failed",
        context: Optional[ErrorContext] = None,
        severity: ErrorSeverity = ErrorSeverity.MEDIUM
    ):
        if not errors:
            errors = [ErrorDetail.create(message="Unknown validation error")]
        
        # Group errors by field
        field_errors = defaultdict(list)
        for error in errors:
            if error.field:
                field_errors[error.field].append(error.message)
        
        # Create summary message
        if len(errors) == 1:
            summary = errors[0].message
        else:
            field_summaries = []
            for field, messages in field_errors.items():
                if len(messages) == 1:
                    field_summaries.append(f"{field}: {messages[0]}")
                else:
                    field_summaries.append(f"{field}: {len(messages)} errors")
            
            summary = f"Multiple validation errors: {', '.join(field_summaries)}"
        
        super().__init__(
            message=message,
            details=errors,
            context=context,
            severity=severity,
            category=ErrorCategory.VALIDATION,
            code=ErrorCode.VALIDATION_FAILED,
            is_retryable=False,
            suggested_action="Please fix the validation errors and try again",
            documentation_url="/docs/errors/validation"
        )
        
        # Store summary
        self.summary = summary
    
    @classmethod
    def from_single_error(
        cls,
        field: str,
        message: str,
        value: Any = None,
        **kwargs
    ) -> ValidationException:
        """Create from single error"""
        error = ErrorDetail.create(
            field=field,
            message=message,
            value=value
        )
        return cls(errors=[error], **kwargs)


# ============ Factory Functions ============
def create_error_detail(
    field: Optional[str] = None,
    message: str = "",
    code: Optional[str] = None,
    value: Any = None,
    constraint: Any = None,
    path: Optional[str] = None,
    suggestion: Optional[str] = None,
    **metadata
) -> ErrorDetail:
    """Helper function to create ErrorDetail"""
    return ErrorDetail.create(
        field=field,
        message=message,
        code=code,
        value=value,
        constraint=constraint,
        path=path,
        suggestion=suggestion,
        **metadata
    )


def create_error_context(
    operation: str,
    module: Optional[str] = None,
    **kwargs
) -> ErrorContext:
    """Helper function to create ErrorContext"""
    if module is None:
        try:
            frame = inspect.currentframe()
            if frame and frame.f_back:
                caller_frame = frame.f_back
                module = caller_frame.f_globals.get('__name__', 'unknown')
            else:
                module = "unknown"
        except Exception:
            module = "unknown"
    
    return ErrorContext(
        operation=operation,
        module=module,
        **kwargs
    )


# ============ Error Aggregator ============
class ErrorAggregator:
    """Error aggregator"""
    
    @staticmethod
    def aggregate(
        exceptions: List[DomainException],
        main_message: Optional[str] = None,
        context: Optional[ErrorContext] = None
    ) -> DomainException:
        """Combine multiple exceptions into one aggregated exception"""
        if not exceptions:
            raise ValueError("No exceptions to aggregate")
        
        # Collect information
        all_details: List[ErrorDetail] = []
        error_ids: List[str] = []
        
        # Determine highest severity (start with first exception)
        highest_severity = exceptions[0].severity
        categories = set()
        retryable_count = 0
        
        for exc in exceptions:
            all_details.extend(exc.details)
            error_ids.append(exc.error_id)
            
            if exc.severity > highest_severity:
                highest_severity = exc.severity
            
            categories.add(exc.category)
            
            if exc.is_retryable:
                retryable_count += 1
        
        # Determine parameters
        is_retryable = retryable_count == len(exceptions)
        
        if len(categories) == 1:
            category = next(iter(categories))
        else:
            category = ErrorCategory.DOMAIN
        
        # Main message
        if not main_message:
            if len(exceptions) == 1:
                main_message = exceptions[0].message
            else:
                main_message = f"Multiple errors occurred ({len(exceptions)} errors)"
        
        # Create aggregated error
        aggregated_details = all_details.copy()
        aggregated_details.append(create_error_detail(
            message=f"Aggregated from {len(exceptions)} errors",
            metadata={"error_ids": error_ids}
        ))
        
        return DomainException(
            message=main_message,
            details=aggregated_details,
            context=context or create_error_context("aggregated_operation"),
            severity=highest_severity,
            category=category,
            code="AGGREGATED_ERROR",
            is_retryable=is_retryable,
            suggested_action="Review all error details below"
        )
    
    @staticmethod
    def group_by_type(exceptions: List[DomainException]) -> Dict[str, List[DomainException]]:
        """Group exceptions by type"""
        grouped: Dict[str, List[DomainException]] = defaultdict(list)
        
        for exc in exceptions:
            grouped[exc.error_type].append(exc)
        
        return dict(grouped)
    
    @staticmethod
    def group_by_category(exceptions: List[DomainException]) -> Dict[ErrorCategory, List[DomainException]]:
        """Group exceptions by category"""
        grouped: Dict[ErrorCategory, List[DomainException]] = defaultdict(list)
        
        for exc in exceptions:
            grouped[exc.category].append(exc)
        
        return dict(grouped)


# ============ Error Registry ============
class ErrorRegistry:
    """Registry for managing and tracking errors"""
    
    _instance = None
    _lock = threading.RLock()
    
    def __new__(cls):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialize()
            return cls._instance
    
    def _initialize(self):
        self._errors_by_id: Dict[str, DomainException] = {}
        self._errors_by_type: Dict[str, List[DomainException]] = defaultdict(list)
        self._errors_by_category: Dict[ErrorCategory, List[DomainException]] = defaultdict(list)
        self._errors_by_severity: Dict[ErrorSeverity, List[DomainException]] = defaultdict(list)
        self._max_size = 10000
        self._expiry_days = 30
        self._cleanup_interval = 3600  # 1 hour
        self._last_cleanup = datetime.now(timezone.utc)
    
    def register(self, error: DomainException) -> None:
        """Register error in registry"""
        with self._lock:
            # Auto cleanup
            self._auto_cleanup()
            
            # Check size
            if len(self._errors_by_id) >= self._max_size:
                self._remove_oldest()
            
            # Register error
            self._errors_by_id[error.error_id] = error
            self._errors_by_type[error.error_type].append(error)
            self._errors_by_category[error.category].append(error)
            self._errors_by_severity[error.severity].append(error)
            
            logger.debug(f"Error registered: {error.error_id} - {error.error_type}")
    
    def get(self, error_id: str) -> Optional[DomainException]:
        """Get error by ID"""
        with self._lock:
            return self._errors_by_id.get(error_id)
    
    def find_by_type(self, error_type: str, limit: int = 100) -> List[DomainException]:
        """Find errors by type"""
        with self._lock:
            return self._errors_by_type.get(error_type, [])[:limit]
    
    def find_by_category(self, category: ErrorCategory, limit: int = 100) -> List[DomainException]:
        """Find errors by category"""
        with self._lock:
            return self._errors_by_category.get(category, [])[:limit]
    
    def find_by_severity(self, severity: ErrorSeverity, limit: int = 100) -> List[DomainException]:
        """Find errors by severity"""
        with self._lock:
            return self._errors_by_severity.get(severity, [])[:limit]
    
    def get_stats(self) -> Dict[str, Any]:
        """Get registry statistics"""
        with self._lock:
            total_errors = len(self._errors_by_id)
            
            # Category distribution
            category_dist = {
                category.value: len(errors)
                for category, errors in self._errors_by_category.items()
            }
            
            # Severity distribution
            severity_dist = {
                severity.name: len(errors)
                for severity, errors in self._errors_by_severity.items()
            }
            
            return {
                "total_errors": total_errors,
                "max_size": self._max_size,
                "category_distribution": category_dist,
                "severity_distribution": severity_dist,
                "unique_error_types": len(self._errors_by_type)
            }
    
    def clear(self) -> None:
        """Clear all errors"""
        with self._lock:
            self._errors_by_id.clear()
            self._errors_by_type.clear()
            self._errors_by_category.clear()
            self._errors_by_severity.clear()
            logger.info("Error registry cleared")
    
    def _auto_cleanup(self) -> None:
        """Auto cleanup old errors"""
        now = datetime.now(timezone.utc)
        if (now - self._last_cleanup).total_seconds() < self._cleanup_interval:
            return
        
        cutoff_date = now - timedelta(days=self._expiry_days)
        
        to_remove = []
        for error_id, error in self._errors_by_id.items():
            if error.timestamp < cutoff_date:
                to_remove.append(error_id)
        
        if to_remove:
            logger.info(f"Cleaning up {len(to_remove)} old errors")
            for error_id in to_remove:
                self._remove_error(error_id)
        
        self._last_cleanup = now
    
    def _remove_error(self, error_id: str) -> None:
        """Remove an error"""
        error = self._errors_by_id.pop(error_id, None)
        if not error:
            return
        
        # Remove from type
        if error.error_type in self._errors_by_type:
            self._errors_by_type[error.error_type] = [
                e for e in self._errors_by_type[error.error_type]
                if e.error_id != error_id
            ]
        
        # Remove from category
        if error.category in self._errors_by_category:
            self._errors_by_category[error.category] = [
                e for e in self._errors_by_category[error.category]
                if e.error_id != error_id
            ]
        
        # Remove from severity
        if error.severity in self._errors_by_severity:
            self._errors_by_severity[error.severity] = [
                e for e in self._errors_by_severity[error.severity]
                if e.error_id != error_id
            ]
    
    def _remove_oldest(self) -> None:
        """Remove oldest error"""
        if not self._errors_by_id:
            return
        
        oldest_error = min(
            self._errors_by_id.values(),
            key=lambda e: e.timestamp
        )
        logger.debug(f"Removing oldest error: {oldest_error.error_id}")
        self._remove_error(oldest_error.error_id)


# ============ Example Usage ============
def run