"""
Domain Exception System
======================
Comprehensive domain-level exception handling for business applications.
Implements clean architecture principles with strong typing and error handling.
"""

from __future__ import annotations
import json
import traceback
import inspect
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from typing import (
    Any, Optional, Dict, List, Type, Union, Callable,
    TypeVar, Generic, cast, get_type_hints
)
from uuid import UUID, uuid4
from functools import wraps
from contextlib import AbstractContextManager
import logging
import re

# Type variables for generic programming
T = TypeVar('T')
E = TypeVar('E', bound=Exception)

# Configure logging
logger = logging.getLogger(__name__)


class ErrorSeverity(Enum):
    """Error severity levels."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ErrorCategory(Enum):
    """Error categories for classification."""
    VALIDATION = "VALIDATION"
    BUSINESS_RULE = "BUSINESS_RULE"
    NOT_FOUND = "NOT_FOUND"
    CONFLICT = "CONFLICT"
    AUTHORIZATION = "AUTHORIZATION"
    INTEGRITY = "INTEGRITY"
    STATE = "STATE"
    SERVICE = "SERVICE"
    INFRASTRUCTURE = "INFRASTRUCTURE"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, kw_only=True)
class ErrorDetail:
    """
    Immutable error detail with complete information.
    """
    code: str
    message: str
    target: Optional[str] = None
    severity: ErrorSeverity = ErrorSeverity.MEDIUM
    category: ErrorCategory = ErrorCategory.UNKNOWN
    timestamp: datetime = field(default_factory=datetime.utcnow)
    error_id: UUID = field(default_factory=uuid4)
    stack_trace: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self) -> None:
        """Post-initialization validation."""
        if not self.code or not isinstance(self.code, str):
            raise ValueError("Error code must be a non-empty string")
        if not self.message or not isinstance(self.message, str):
            raise ValueError("Error message must be a non-empty string")
    
    @classmethod
    def from_exception(
        cls,
        exc: Exception,
        code: str = "UNKNOWN_ERROR",
        target: Optional[str] = None,
        **metadata: Any
    ) -> ErrorDetail:
        """Create ErrorDetail from an exception."""
        return cls(
            code=code,
            message=str(exc),
            target=target,
            stack_trace="".join(traceback.format_exception(
                type(exc), exc, exc.__traceback__
            )),
            metadata=metadata
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        data["error_id"] = str(self.error_id)
        data["severity"] = self.severity.value
        data["category"] = self.category.value
        return data


class DomainException(Exception):
    """
    Base exception for all domain errors.
    Immutable and serializable.
    """
    
    # Class-level configuration
    DEFAULT_ERROR_CODE: str = "DOMAIN_ERROR"
    DEFAULT_HTTP_STATUS: int = 400
    LOG_LEVEL: int = logging.ERROR
    
    def __init__(
        self,
        message: str,
        *,
        error_code: Optional[str] = None,
        details: Optional[List[ErrorDetail]] = None,
        http_status_code: Optional[int] = None,
        severity: ErrorSeverity = ErrorSeverity.MEDIUM,
        category: ErrorCategory = ErrorCategory.UNKNOWN,
        error_id: Optional[UUID] = None,
        cause: Optional[Exception] = None,
        context: Optional[Dict[str, Any]] = None,
        **metadata: Any,
    ) -> None:
        """
        Initialize domain exception.
        
        Args:
            message: Human-readable error message
            error_code: Unique error identifier
            details: List of error details
            http_status_code: HTTP status code for API responses
            severity: Error severity level
            category: Error category
            error_id: Unique error identifier
            cause: Original exception that caused this one
            context: Contextual information about where error occurred
            **metadata: Additional metadata
        """
        self._message = message
        self._error_code = error_code or self.DEFAULT_ERROR_CODE
        self._details = details or []
        self._http_status_code = http_status_code or self.DEFAULT_HTTP_STATUS
        self._severity = severity
        self._category = category
        self._error_id = error_id or uuid4()
        self._cause = cause
        self._context = context or {}
        self._metadata = metadata
        self._timestamp = datetime.utcnow()
        
        # Log the exception
        self._log()
        
        # Initialize parent
        super().__init__(self._message)
    
    @property
    def message(self) -> str:
        """Get error message."""
        return self._message
    
    @property
    def error_code(self) -> str:
        """Get error code."""
        return self._error_code
    
    @property
    def details(self) -> List[ErrorDetail]:
        """Get error details."""
        return self._details.copy()
    
    @property
    def http_status_code(self) -> int:
        """Get HTTP status code."""
        return self._http_status_code
    
    @property
    def severity(self) -> ErrorSeverity:
        """Get error severity."""
        return self._severity
    
    @property
    def category(self) -> ErrorCategory:
        """Get error category."""
        return self._category
    
    @property
    def error_id(self) -> UUID:
        """Get error ID."""
        return self._error_id
    
    @property
    def timestamp(self) -> datetime:
        """Get timestamp."""
        return self._timestamp
    
    @property
    def cause(self) -> Optional[Exception]:
        """Get cause exception."""
        return self._cause
    
    @property
    def metadata(self) -> Dict[str, Any]:
        """Get metadata."""
        return self._metadata.copy()
    
    @property
    def context(self) -> Dict[str, Any]:
        """Get context."""
        return self._context.copy()
    
    def _log(self) -> None:
        """Log the exception."""
        log_message = {
            "error_id": str(self._error_id),
            "error_code": self._error_code,
            "message": self._message,
            "severity": self._severity.value,
            "category": self._category.value,
            "timestamp": self._timestamp.isoformat(),
            "context": self._context,
            "metadata": self._metadata,
        }
        
        if self._cause:
            log_message["cause"] = str(self._cause)
        
        logger.log(
            self.LOG_LEVEL,
            "Domain Exception: %s",
            json.dumps(log_message, default=str)
        )
    
    def __str__(self) -> str:
        """String representation."""
        details_count = len(self._details)
        details_str = f" ({details_count} detail(s))" if details_count > 0 else ""
        return f"{self.__class__.__name__}[{self._error_code}]: {self._message}{details_str}"
    
    def __repr__(self) -> str:
        """Debug representation."""
        return (
            f"{self.__class__.__name__}("
            f"message={repr(self._message)}, "
            f"error_code={repr(self._error_code)}, "
            f"error_id={repr(self._error_id)})"
        )
    
    def with_detail(
        self,
        detail: ErrorDetail
    ) -> DomainException:
        """Return a new exception with additional detail."""
        new_details = self._details + [detail]
        return self.__class__(
            message=self._message,
            error_code=self._error_code,
            details=new_details,
            http_status_code=self._http_status_code,
            severity=self._severity,
            category=self._category,
            error_id=self._error_id,
            cause=self._cause,
            context=self._context,
            **self._metadata,
        )
    
    def with_context(self, **context: Any) -> DomainException:
        """Return a new exception with additional context."""
        new_context = {**self._context, **context}
        return self.__class__(
            message=self._message,
            error_code=self._error_code,
            details=self._details,
            http_status_code=self._http_status_code,
            severity=self._severity,
            category=self._category,
            error_id=self._error_id,
            cause=self._cause,
            context=new_context,
            **self._metadata,
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        result = {
            "error": {
                "id": str(self._error_id),
                "code": self._error_code,
                "message": self._message,
                "severity": self._severity.value,
                "category": self._category.value,
                "timestamp": self._timestamp.isoformat(),
                "http_status": self._http_status_code,
                "context": self._context,
                "metadata": self._metadata,
            },
            "details": [detail.to_dict() for detail in self._details],
        }
        
        if self._cause:
            result["cause"] = {
                "type": self._cause.__class__.__name__,
                "message": str(self._cause)
            }
            
        return result
    
    def to_json(self, indent: Optional[int] = 2) -> str:
        """Convert to JSON string."""
        return json.dumps(self.to_dict(), default=str, indent=indent)
    
    def get_full_traceback(self) -> str:
        """Get full traceback including cause."""
        tb_lines = traceback.format_exception(
            type(self), self, self.__traceback__
        )
        if self._cause:
            tb_lines.append("\n\nCaused by:\n")
            tb_lines.extend(traceback.format_exception(
                type(self._cause), self._cause, self._cause.__traceback__
            ))
        return "".join(tb_lines)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> DomainException:
        """Create exception from dictionary."""
        error_data = data["error"]
        details_data = data.get("details", [])
        cause_data = data.get("cause")
        
        # Parse details
        details: List[ErrorDetail] = []
        for detail_dict in details_data:
            detail = ErrorDetail(
                code=detail_dict["code"],
                message=detail_dict["message"],
                target=detail_dict.get("target"),
                severity=ErrorSeverity(detail_dict.get("severity", "MEDIUM")),
                category=ErrorCategory(detail_dict.get("category", "UNKNOWN")),
                timestamp=datetime.fromisoformat(detail_dict["timestamp"]),
                error_id=UUID(detail_dict["error_id"]),
                stack_trace=detail_dict.get("stack_trace"),
                metadata=detail_dict.get("metadata", {}),
            )
            details.append(detail)
        
        # Parse cause if present
        cause = None
        if cause_data:
            cause = Exception(f"{cause_data['type']}: {cause_data['message']}")
        
        # Create exception
        return cls(
            message=error_data["message"],
            error_code=error_data["code"],
            details=details,
            http_status_code=error_data["http_status"],
            severity=ErrorSeverity(error_data["severity"]),
            category=ErrorCategory(error_data["category"]),
            error_id=UUID(error_data["id"]),
            cause=cause,
            context=error_data.get("context", {}),
            **error_data.get("metadata", {}),
        )


class ValidationException(DomainException):
    """Validation errors."""
    DEFAULT_ERROR_CODE = "VALIDATION_ERROR"
    DEFAULT_HTTP_STATUS = 422
    LOG_LEVEL = logging.WARNING
    
    def __init__(
        self,
        message: str = "Validation failed",
        *,
        violations: Optional[List[Dict[str, Any]]] = None,
        **kwargs
    ) -> None:
        details = []
        if violations:
            for violation in violations:
                details.append(ErrorDetail(
                    code=violation.get("code", "VALIDATION_FAILED"),
                    message=violation.get("message", "Invalid value"),
                    target=violation.get("field"),
                    category=ErrorCategory.VALIDATION,
                    severity=ErrorSeverity.LOW,
                    metadata=violation.get("metadata", {})
                ))
        
        super().__init__(
            message=message,
            error_code=self.DEFAULT_ERROR_CODE,
            details=details,
            http_status_code=self.DEFAULT_HTTP_STATUS,
            category=ErrorCategory.VALIDATION,
            **kwargs
        )


class BusinessRuleException(DomainException):
    """Business rule violations."""
    DEFAULT_ERROR_CODE = "BUSINESS_RULE_VIOLATION"
    DEFAULT_HTTP_STATUS = 409
    LOG_LEVEL = logging.WARNING
    
    def __init__(
        self,
        message: str,
        *,
        rule_name: Optional[str] = None,
        rule_params: Optional[Dict[str, Any]] = None,
        **kwargs
    ) -> None:
        metadata = kwargs.pop("metadata", {})
        if rule_name:
            metadata["rule_name"] = rule_name
        if rule_params:
            metadata["rule_params"] = rule_params
        
        super().__init__(
            message=message,
            error_code=self.DEFAULT_ERROR_CODE,
            http_status_code=self.DEFAULT_HTTP_STATUS,
            category=ErrorCategory.BUSINESS_RULE,
            metadata=metadata,
            **kwargs
        )


class EntityNotFoundException(DomainException):
    """Entity not found errors."""
    DEFAULT_ERROR_CODE = "ENTITY_NOT_FOUND"
    DEFAULT_HTTP_STATUS = 404
    LOG_LEVEL = logging.INFO
    
    def __init__(
        self,
        entity_type: str,
        identifier: Any,
        *,
        identifier_name: str = "id",
        **kwargs
    ) -> None:
        message = f"{entity_type} with {identifier_name} '{identifier}' not found"
        metadata = {
            "entity_type": entity_type,
            "identifier": identifier,
            "identifier_name": identifier_name,
        }
        
        super().__init__(
            message=message,
            error_code=self.DEFAULT_ERROR_CODE,
            http_status_code=self.DEFAULT_HTTP_STATUS,
            category=ErrorCategory.NOT_FOUND,
            metadata=metadata,
            **kwargs
        )


class DomainConflictException(DomainException):
    """Domain conflicts."""
    DEFAULT_ERROR_CODE = "DOMAIN_CONFLICT"
    DEFAULT_HTTP_STATUS = 409
    
    def __init__(
        self,
        message: str,
        *,
        conflict_type: Optional[str] = None,
        conflicting_entities: Optional[List[str]] = None,
        **kwargs
    ) -> None:
        metadata = kwargs.pop("metadata", {})
        if conflict_type:
            metadata["conflict_type"] = conflict_type
        if conflicting_entities:
            metadata["conflicting_entities"] = conflicting_entities
        
        super().__init__(
            message=message,
            error_code=self.DEFAULT_ERROR_CODE,
            http_status_code=self.DEFAULT_HTTP_STATUS,
            category=ErrorCategory.CONFLICT,
            metadata=metadata,
            **kwargs
        )


class UnauthorizedDomainActionException(DomainException):
    """Unauthorized actions."""
    DEFAULT_ERROR_CODE = "UNAUTHORIZED_ACTION"
    DEFAULT_HTTP_STATUS = 403
    
    def __init__(
        self,
        message: str = "Unauthorized action",
        *,
        required_permissions: Optional[List[str]] = None,
        user_permissions: Optional[List[str]] = None,
        action: Optional[str] = None,
        **kwargs
    ) -> None:
        metadata = kwargs.pop("metadata", {})
        if required_permissions:
            metadata["required_permissions"] = required_permissions
        if user_permissions:
            metadata["user_permissions"] = user_permissions
        if action:
            metadata["action"] = action
        
        super().__init__(
            message=message,
            error_code=self.DEFAULT_ERROR_CODE,
            http_status_code=self.DEFAULT_HTTP_STATUS,
            category=ErrorCategory.AUTHORIZATION,
            metadata=metadata,
            **kwargs
        )


class DomainIntegrityException(DomainException):
    """Domain integrity violations."""
    DEFAULT_ERROR_CODE = "DOMAIN_INTEGRITY_VIOLATION"
    DEFAULT_HTTP_STATUS = 422
    
    def __init__(
        self,
        message: str = "Domain integrity violation",
        *,
        constraints: Optional[List[str]] = None,
        **kwargs
    ) -> None:
        metadata = kwargs.pop("metadata", {})
        if constraints:
            metadata["constraints"] = constraints
        
        super().__init__(
            message=message,
            error_code=self.DEFAULT_ERROR_CODE,
            http_status_code=self.DEFAULT_HTTP_STATUS,
            category=ErrorCategory.INTEGRITY,
            metadata=metadata,
            **kwargs
        )


class DomainStateException(DomainException):
    """Invalid domain state."""
    DEFAULT_ERROR_CODE = "INVALID_DOMAIN_STATE"
    DEFAULT_HTTP_STATUS = 422
    
    def __init__(
        self,
        message: str,
        *,
        current_state: Optional[str] = None,
        expected_states: Optional[List[str]] = None,
        state_machine: Optional[str] = None,
        **kwargs
    ) -> None:
        metadata = kwargs.pop("metadata", {})
        if current_state:
            metadata["current_state"] = current_state
        if expected_states:
            metadata["expected_states"] = expected_states
        if state_machine:
            metadata["state_machine"] = state_machine
        
        super().__init__(
            message=message,
            error_code=self.DEFAULT_ERROR_CODE,
            http_status_code=self.DEFAULT_HTTP_STATUS,
            category=ErrorCategory.STATE,
            metadata=metadata,
            **kwargs
        )


class DomainServiceException(DomainException):
    """Domain service errors."""
    DEFAULT_ERROR_CODE = "DOMAIN_SERVICE_ERROR"
    DEFAULT_HTTP_STATUS = 500
    
    def __init__(
        self,
        message: str,
        *,
        service_name: Optional[str] = None,
        operation: Optional[str] = None,
        **kwargs
    ) -> None:
        metadata = kwargs.pop("metadata", {})
        if service_name:
            metadata["service_name"] = service_name
        if operation:
            metadata["operation"] = operation
        
        super().__init__(
            message=message,
            error_code=self.DEFAULT_ERROR_CODE,
            http_status_code=self.DEFAULT_HTTP_STATUS,
            category=ErrorCategory.SERVICE,
            metadata=metadata,
            **kwargs
        )


class AggregateDomainException(DomainException):
    """Aggregate multiple domain exceptions."""
    DEFAULT_ERROR_CODE = "AGGREGATE_DOMAIN_ERROR"
    DEFAULT_HTTP_STATUS = 400
    
    def __init__(
        self,
        exceptions: List[DomainException],
        message: Optional[str] = None,
        **kwargs
    ) -> None:
        if not exceptions:
            raise ValueError("At least one exception is required")
        
        self._inner_exceptions = exceptions.copy()
        
        if message is None:
            count = len(exceptions)
            if count == 1:
                message = f"1 error occurred: {exceptions[0].message}"
            else:
                message = f"{count} errors occurred"
        
        # Collect all details
        all_details: List[ErrorDetail] = []
        for exc in exceptions:
            all_details.extend(exc.details)
        
        metadata = kwargs.pop("metadata", {})
        metadata["exception_count"] = len(exceptions)
        metadata["exception_types"] = [
            exc.__class__.__name__ for exc in exceptions
        ]
        
        super().__init__(
            message=message,
            error_code=self.DEFAULT_ERROR_CODE,
            details=all_details,
            http_status_code=self.DEFAULT_HTTP_STATUS,
            category=ErrorCategory.UNKNOWN,
            metadata=metadata,
            **kwargs
        )
    
    @property
    def inner_exceptions(self) -> List[DomainException]:
        """Get inner exceptions."""
        return self._inner_exceptions.copy()


# ============================================================================
# VALIDATION UTILITIES
# ============================================================================

class Validator:
    """Advanced validation utility."""
    
    @staticmethod
    def validate_required(
        value: Any,
        field_name: str,
        entity_name: str,
        **context: Any
    ) -> None:
        """Validate required field."""
        if value is None:
            raise ValidationException(
                message=f"{field_name} is required",
                violations=[
                    {
                        "code": "REQUIRED_FIELD",
                        "message": f"{field_name} is required for {entity_name}",
                        "field": field_name,
                        "metadata": context
                    }
                ]
            )
        
        if isinstance(value, str) and not value.strip():
            raise ValidationException(
                message=f"{field_name} cannot be empty",
                violations=[
                    {
                        "code": "EMPTY_FIELD",
                        "message": f"{field_name} cannot be empty",
                        "field": field_name,
                        "metadata": context
                    }
                ]
            )
    
    @staticmethod
    def validate_type(
        value: Any,
        expected_type: Union[Type, tuple],
        field_name: str,
        **context: Any
    ) -> None:
        """Validate type."""
        if not isinstance(value, expected_type):
            raise ValidationException(
                message=f"{field_name} must be of type {expected_type}",
                violations=[
                    {
                        "code": "INVALID_TYPE",
                        "message": f"Expected type {expected_type}, got {type(value)}",
                        "field": field_name,
                        "metadata": {**context, "expected_type": expected_type}
                    }
                ]
            )
    
    @staticmethod
    def validate_length(
        value: str,
        field_name: str,
        *,
        min_length: Optional[int] = None,
        max_length: Optional[int] = None,
        **context: Any
    ) -> None:
        """Validate string length."""
        length = len(value)
        
        if min_length is not None and length < min_length:
            raise ValidationException(
                message=f"{field_name} must be at least {min_length} characters",
                violations=[
                    {
                        "code": "MIN_LENGTH_VIOLATION",
                        "message": f"Minimum length is {min_length}, got {length}",
                        "field": field_name,
                        "metadata": {**context, "min_length": min_length, "actual_length": length}
                    }
                ]
            )
        
        if max_length is not None and length > max_length:
            raise ValidationException(
                message=f"{field_name} must be at most {max_length} characters",
                violations=[
                    {
                        "code": "MAX_LENGTH_VIOLATION",
                        "message": f"Maximum length is {max_length}, got {length}",
                        "field": field_name,
                        "metadata": {**context, "max_length": max_length, "actual_length": length}
                    }
                ]
            )
    
    @staticmethod
    def validate_range(
        value: Union[int, float],
        field_name: str,
        *,
        min_value: Optional[Union[int, float]] = None,
        max_value: Optional[Union[int, float]] = None,
        **context: Any
    ) -> None:
        """Validate numeric range."""
        if min_value is not None and value < min_value:
            raise ValidationException(
                message=f"{field_name} must be at least {min_value}",
                violations=[
                    {
                        "code": "MIN_VALUE_VIOLATION",
                        "message": f"Minimum value is {min_value}, got {value}",
                        "field": field_name,
                        "metadata": {**context, "min_value": min_value, "actual_value": value}
                    }
                ]
            )
        
        if max_value is not None and value > max_value:
            raise ValidationException(
                message=f"{field_name} must be at most {max_value}",
                violations=[
                    {
                        "code": "MAX_VALUE_VIOLATION",
                        "message": f"Maximum value is {max_value}, got {value}",
                        "field": field_name,
                        "metadata": {**context, "max_value": max_value, "actual_value": value}
                    }
                ]
            )
    
    @staticmethod
    def validate_regex(
        value: str,
        pattern: str,
        field_name: str,
        **context: Any
    ) -> None:
        """Validate against regex pattern."""
        if not re.match(pattern, value):
            raise ValidationException(
                message=f"{field_name} has invalid format",
                violations=[
                    {
                        "code": "REGEX_VALIDATION_FAILED",
                        "message": f"Value does not match pattern: {pattern}",
                        "field": field_name,
                        "metadata": {**context, "pattern": pattern}
                    }
                ]
            )
    
    @staticmethod
    def validate_enum(
        value: Any,
        enum_class: Type[Enum],
        field_name: str,
        **context: Any
    ) -> None:
        """Validate enum value."""
        valid_values = [e.value for e in enum_class]
        if value not in valid_values:
            raise ValidationException(
                message=f"{field_name} must be one of {valid_values}",
                violations=[
                    {
                        "code": "INVALID_ENUM_VALUE",
                        "message": f"Valid values are: {valid_values}",
                        "field": field_name,
                        "metadata": {**context, "valid_values": valid_values}
                    }
                ]
            )


# ============================================================================
# TYPE UTILITIES
# ============================================================================

def _is_optional_type(type_hint: Any) -> bool:
    """Check if a type hint is Optional."""
    origin = getattr(type_hint, '__origin__', None)
    return origin is Union and type(None) in type_hint.__args__


def _get_optional_inner_type(type_hint: Any) -> Any:
    """Get inner type from Optional[T]."""
    if _is_optional_type(type_hint):
        # Get the non-None type from Union[T, None]
        for arg in type_hint.__args__:
            if arg is not type(None):
                return arg
    return type_hint


# ============================================================================
# DECORATORS
# ============================================================================

def domain_exception_handler(
    *exception_types: Type[Exception],
    raise_as: Optional[Type[DomainException]] = None,
    include_context: bool = True
) -> Callable:
    """
    Decorator to handle and convert exceptions to domain exceptions.
    
    Args:
        *exception_types: Exception types to catch
        raise_as: Domain exception type to raise (default: DomainException)
        include_context: Whether to include function context in error
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return func(*args, **kwargs)
            except tuple(exception_types or (Exception,)) as exc:
                # Don't wrap domain exceptions
                if isinstance(exc, DomainException):
                    raise
                
                # Build context
                context = {}
                if include_context:
                    context.update({
                        "function": func.__name__,
                        "module": func.__module__,
                        "args_count": len(args),
                        "kwargs_keys": list(kwargs.keys())
                    })
                
                # Create domain exception
                if raise_as:
                    domain_exc = raise_as(
                        message=str(exc),
                        cause=exc,
                        context=context
                    )
                else:
                    domain_exc = DomainException(
                        message=str(exc),
                        cause=exc,
                        context=context
                    )
                
                raise domain_exc from exc
        
        return wrapper
    return decorator


def validate_parameters(
    validate_return: bool = False,
    skip_validation: bool = False
) -> Callable:
    """
    Decorator to validate function parameters and return value.
    
    Args:
        validate_return: Whether to validate return value
        skip_validation: Skip validation entirely (useful for debugging)
    """
    def decorator(func: Callable) -> Callable:
        # Get type hints
        type_hints = get_type_hints(func)
        return_type = type_hints.get("return")
        
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if skip_validation:
                return func(*args, **kwargs)
            
            # Get function signature
            sig = inspect.signature(func)
            bound_args = sig.bind(*args, **kwargs)
            bound_args.apply_defaults()
            
            # Validate parameters
            for param_name, param in sig.parameters.items():
                if param_name in type_hints and param_name in bound_args.arguments:
                    expected_type = type_hints[param_name]
                    value = bound_args.arguments[param_name]
                    
                    # Skip None values for Optional types
                    if _is_optional_type(expected_type) and value is None:
                        continue
                    
                    # Get actual type to validate (strip Optional)
                    actual_type = _get_optional_inner_type(expected_type)
                    
                    # Skip Any type
                    if actual_type is Any:
                        continue
                    
                    # Validate type
                    if not isinstance(value, actual_type):
                        raise ValidationException(
                            message=f"Invalid type for parameter '{param_name}'",
                            violations=[
                                {
                                    "code": "INVALID_PARAMETER_TYPE",
                                    "message": f"Expected type {actual_type}, got {type(value)}",
                                    "field": param_name,
                                    "metadata": {
                                        "function": func.__name__,
                                        "expected_type": str(actual_type),
                                        "actual_type": str(type(value))
                                    }
                                }
                            ]
                        )
            
            # Call function
            result = func(*args, **kwargs)
            
            # Validate return value
            if validate_return and return_type and return_type != type(None):
                if not _is_optional_type(return_type) or result is not None:
                    expected_type = _get_optional_inner_type(return_type)
                    if expected_type is not Any and not isinstance(result, expected_type):
                        raise ValidationException(
                            message=f"Invalid return type from '{func.__name__}'",
                            violations=[
                                {
                                    "code": "INVALID_RETURN_TYPE",
                                    "message": f"Expected type {expected_type}, got {type(result)}",
                                    "field": "return_value",
                                    "metadata": {
                                        "function": func.__name__,
                                        "expected_type": str(expected_type),
                                        "actual_type": str(type(result))
                                    }
                                }
                            ]
                        )
            
            return result
        
        return wrapper
    return decorator


# ============================================================================
# CONTEXT MANAGERS
# ============================================================================

class DomainOperation(AbstractContextManager):
    """
    Context manager for domain operations with comprehensive error handling.
    """
    
    def __init__(
        self,
        operation_name: str,
        *,
        aggregate_errors: bool = False,
        suppress_errors: bool = False,
        log_errors: bool = True,
        **context: Any
    ) -> None:
        self.operation_name = operation_name
        self.aggregate_errors = aggregate_errors
        self.suppress_errors = suppress_errors
        self.log_errors = log_errors
        self.context = context
        self.exceptions: List[DomainException] = []
        self._success = False
    
    def __enter__(self) -> DomainOperation:
        logger.info(
            "Starting domain operation: %s",
            self.operation_name,
            extra=self.context
        )
        return self
    
    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[Any]
    ) -> Optional[bool]:
        if exc_val is not None and isinstance(exc_val, DomainException):
            # Add context to exception
            exc_val = exc_val.with_context(
                operation_name=self.operation_name,
                **self.context
            )
            
            if self.log_errors:
                logger.error(
                    "Domain operation failed: %s",
                    self.operation_name,
                    exc_info=True,
                    extra={**self.context, "error": str(exc_val)}
                )
            
            if self.aggregate_errors:
                self.exceptions.append(exc_val)
                return True  # Suppress exception
            
            if self.suppress_errors:
                return True  # Suppress exception
            
            # Re-raise with added context
            raise exc_val from exc_val
        
        self._success = True
        logger.info(
            "Domain operation completed: %s",
            self.operation_name,
            extra=self.context
        )
        return None
    
    @property
    def success(self) -> bool:
        """Check if operation was successful."""
        return self._success
    
    @property
    def failed(self) -> bool:
        """Check if operation failed."""
        return not self._success or bool(self.exceptions)
    
    def raise_aggregated(self) -> None:
        """Raise aggregated exceptions."""
        if self.exceptions:
            raise AggregateDomainException(
                exceptions=self.exceptions,
                message=f"Operation '{self.operation_name}' failed with {len(self.exceptions)} errors",
                context=self.context
            )
    
    def execute(self, func: Callable, *args: Any, **kwargs: Any) -> Any:
        """
        Execute a function within the operation context.
        
        Args:
            func: Function to execute
            *args: Function arguments
            **kwargs: Function keyword arguments
        
        Returns:
            Function result
        
        Raises:
            DomainException: If function fails
        """
        try:
            return func(*args, **kwargs)
        except DomainException as exc:
            # Add operation context
            exc = exc.with_context(
                operation_name=self.operation_name,
                **self.context
            )
            
            if self.aggregate_errors:
                self.exceptions.append(exc)
                return None
            
            raise exc


# ============================================================================
# ERROR HANDLER
# ============================================================================

class DomainErrorHandler:
    """
    Centralized error handler for domain exceptions.
    """
    
    @staticmethod
    def handle(
        exc: Exception,
        *,
        context: Optional[Dict[str, Any]] = None,
        default_exception: Type[DomainException] = DomainException
    ) -> DomainException:
        """
        Handle an exception, converting it to domain exception if needed.
        
        Args:
            exc: Exception to handle
            context: Additional context
            default_exception: Default domain exception type
        
        Returns:
            Domain exception
        """
        if isinstance(exc, DomainException):
            if context:
                return exc.with_context(**context)
            return exc
        
        # Convert to domain exception
        return default_exception(
            message=str(exc),
            cause=exc,
            context=context or {}
        )
    
    @staticmethod
    def execute_safely(
        func: Callable[..., T],
        *args: Any,
        **kwargs: Any
    ) -> Union[T, DomainException]:
        """
        Execute function safely, returning either result or exception.
        
        Args:
            func: Function to execute
            *args: Function arguments
            **kwargs: Function keyword arguments
        
        Returns:
            Function result or domain exception
        """
        try:
            return func(*args, **kwargs)
        except Exception as exc:
            return DomainErrorHandler.handle(exc)
    
    @staticmethod
    def retry_on_exception(
        func: Callable[..., T],
        max_attempts: int = 3,
        retry_on: Optional[List[Type[Exception]]] = None,
        delay_seconds: float = 1.0,
        *args: Any,
        **kwargs: Any
    ) -> T:
        """
        Execute function with retry logic.
        
        Args:
            func: Function to execute
            max_attempts: Maximum retry attempts
            retry_on: Exception types to retry on
            delay_seconds: Delay between retries
            *args: Function arguments
            **kwargs: Function keyword arguments
        
        Returns:
            Function result
        
        Raises:
            Last exception after all attempts fail
        """
        import time
        
        retry_on = retry_on or [DomainException]
        last_exception: Optional[Exception] = None
        
        for attempt in range(1, max_attempts + 1):
            try:
                return func(*args, **kwargs)
            except tuple(retry_on) as exc:
                last_exception = exc
                logger.warning(
                    "Attempt %d/%d failed: %s",
                    attempt, max_attempts, str(exc)
                )
                if attempt == max_attempts:
                    break
                time.sleep(delay_seconds)
        
        if last_exception:
            raise DomainErrorHandler.handle(last_exception)
        
        raise DomainException("Max attempts reached without execution")


# ============================================================================
# EXPORTS
# ============================================================================

__all__ = [
    # Base classes
    "DomainException",
    "ErrorDetail",
    "ErrorSeverity",
    "ErrorCategory",
    
    # Specific exceptions
    "ValidationException",
    "BusinessRuleException",
    "EntityNotFoundException",
    "DomainConflictException",
    "UnauthorizedDomainActionException",
    "DomainIntegrityException",
    "DomainStateException",
    "DomainServiceException",
    "AggregateDomainException",
    
    # Validators
    "Validator",
    
    # Decorators
    "domain_exception_handler",
    "validate_parameters",
    
    # Context managers
    "DomainOperation",
    
    # Error handler
    "DomainErrorHandler",
]

# Export common functions for convenience
validate_required = Validator.validate_required
validate_type = Validator.validate_type
validate_length = Validator.validate_length
validate_range = Validator.validate_range
validate_regex = Validator.validate_regex
validate_enum = Validator.validate_enum