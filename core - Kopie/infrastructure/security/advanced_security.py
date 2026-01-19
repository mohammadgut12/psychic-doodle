"""
Complete Advanced Security and Threat Detection System for User Domain.
Improved Production-Ready Version with all fixes.
"""

from __future__ import annotations
import asyncio
import hashlib
import hmac
import json
import logging
import re
import time
import random
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from decimal import Decimal
from enum import Enum
from ipaddress import ip_address, IPv4Address, IPv6Address
from typing import (
    Any, Dict, List, Optional, Set, Tuple, Union, Callable,
    Awaitable, Pattern, ClassVar, Deque, Type, cast
)
from collections import defaultdict, deque
from abc import ABC, abstractmethod
import uuid
from math import radians, sin, cos, sqrt, atan2

# Import برای استفاده شرطی از کتابخانه‌های optional
try:
    import aioredis
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False
    aioredis = None

try:
    import aiohttp
    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False
    aiohttp = None

logger = logging.getLogger(__name__)


# ============================================================================
# ENUM Definitions (اضافه شده)
# ============================================================================

class ThreatLevel(Enum):
    """Threat level classification."""
    INFO = "info"        # Information only
    LOW = "low"          # Low risk
    MEDIUM = "medium"    # Medium risk
    HIGH = "high"        # High risk
    CRITICAL = "critical" # Critical risk


class ThreatType(Enum):
    """Types of security threats."""
    BRUTE_FORCE = "brute_force"
    CREDENTIAL_STUFFING = "credential_stuffing"
    IMPOSSIBLE_TRAVEL = "impossible_travel"
    ACCOUNT_TAKEOVER = "account_takeover"
    MALICIOUS_INPUT = "malicious_input"
    RATE_LIMIT = "rate_limit"
    IP_REPUTATION = "ip_reputation"
    BEHAVIORAL_ANOMALY = "behavioral_anomaly"
    DATA_EXFILTRATION = "data_exfiltration"
    SESSION_HIJACKING = "session_hijacking"


class CircuitBreakerState(Enum):
    """Circuit breaker states."""
    CLOSED = "closed"      # Normal operation
    OPEN = "open"          # Circuit is open
    HALF_OPEN = "half_open" # Testing if service is back


# ============================================================================
# Security Exceptions
# ============================================================================

class SecurityException(Exception):
    """Base exception for security-related errors."""
    
    def __init__(
        self,
        message: str,
        threat_level: str = "medium",
        user_message: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None
    ):
        super().__init__(message)
        self.code = "SECURITY_ERROR"
        self.threat_level = threat_level
        self.user_message = user_message or "A security error occurred"
        self.context = context or {}


class CircuitBreakerOpenError(Exception):
    """Exception raised when circuit breaker is open."""
    def __init__(self, message: str, retry_after: int = 60):
        super().__init__(message)
        self.retry_after = retry_after


class MaxRetriesExceededError(Exception):
    """Exception raised when max retries exceeded."""
    def __init__(self, message: str, last_exception: Optional[Exception] = None):
        super().__init__(message)
        self.last_exception = last_exception


# ============================================================================
# Resilience Patterns
# ============================================================================

@dataclass
class CircuitBreakerMetrics:
    """Metrics for circuit breaker."""
    failures: int = 0
    successes: int = 0
    last_failure: Optional[datetime] = None
    last_success: Optional[datetime] = None


class CircuitBreaker:
    """Circuit breaker برای مدیریت failure در سرویس‌های خارجی."""
    
    def __init__(
        self,
        name: str,
        failure_threshold: int = 5,
        reset_timeout: int = 60,
        half_open_max_attempts: int = 3
    ):
        self.name = name
        self.state = CircuitBreakerState.CLOSED
        self.metrics = CircuitBreakerMetrics()
        self.failure_threshold = failure_threshold
        self.reset_timeout = reset_timeout
        self.half_open_max_attempts = half_open_max_attempts
        self.half_open_attempts = 0
        self._lock = asyncio.Lock()
    
    async def execute(self, func: Callable, *args, **kwargs) -> Any:
        """تابع را با محافظت circuit breaker اجرا می‌کند."""
        async with self._lock:
            if self.state == CircuitBreakerState.OPEN:
                # چک کردن timeout
                if (self.metrics.last_failure and 
                    datetime.utcnow() - self.metrics.last_failure > timedelta(seconds=self.reset_timeout)):
                    self.state = CircuitBreakerState.HALF_OPEN
                    self.half_open_attempts = 0
                    logger.info(f"Circuit breaker '{self.name}' transitioned to HALF_OPEN")
                else:
                    raise CircuitBreakerOpenError(
                        f"Circuit breaker '{self.name}' is OPEN",
                        retry_after=self.reset_timeout
                    )
            
            if self.state == CircuitBreakerState.HALF_OPEN:
                if self.half_open_attempts >= self.half_open_max_attempts:
                    # بازگشت به حالت OPEN
                    self.state = CircuitBreakerState.OPEN
                    self.metrics.last_failure = datetime.utcnow()
                    logger.error(f"Circuit breaker '{self.name}' failed in HALF_OPEN state")
                    raise CircuitBreakerOpenError(
                        f"Circuit breaker '{self.name}' failed in HALF_OPEN state"
                    )
                self.half_open_attempts += 1
                logger.debug(f"Circuit breaker '{self.name}' HALF_OPEN attempt {self.half_open_attempts}")
        
        try:
            # اجرای تابع اصلی
            if asyncio.iscoroutinefunction(func):
                result = await func(*args, **kwargs)
            else:
                # اگر sync بود، در event loop اجرا شود
                result = await asyncio.get_event_loop().run_in_executor(None, func, *args, **kwargs)
            
            # ثبت موفقیت
            await self._record_success()
            return result
            
        except Exception as e:
            # ثبت شکست
            await self._record_failure()
            
            # تغییر state در صورت لزوم
            if (self.state == CircuitBreakerState.CLOSED and 
                self.metrics.failures >= self.failure_threshold):
                self.state = CircuitBreakerState.OPEN
                self.metrics.last_failure = datetime.utcnow()
                logger.error(f"Circuit breaker '{self.name}' transitioned to OPEN due to {self.failure_threshold} failures")
            
            raise e
    
    async def _record_success(self) -> None:
        """ثبت موفقیت."""
        async with self._lock:
            self.metrics.successes += 1
            self.metrics.last_success = datetime.utcnow()
            
            if self.state == CircuitBreakerState.HALF_OPEN:
                # بازگشت به حالت عادی
                self.state = CircuitBreakerState.CLOSED
                self.metrics.failures = 0
                self.half_open_attempts = 0
                logger.info(f"Circuit breaker '{self.name}' reset to CLOSED after successful HALF_OPEN attempt")
    
    async def _record_failure(self) -> None:
        """ثبت شکست."""
        async with self._lock:
            self.metrics.failures += 1
            self.metrics.last_failure = datetime.utcnow()
            logger.debug(f"Circuit breaker '{self.name}' recorded failure (total: {self.metrics.failures})")
    
    def get_status(self) -> Dict[str, Any]:
        """وضعیت فعلی circuit breaker."""
        return {
            "name": self.name,
            "state": self.state.value,
            "metrics": {
                "failures": self.metrics.failures,
                "successes": self.metrics.successes,
                "last_failure": self.metrics.last_failure.isoformat() if self.metrics.last_failure else None,
                "last_success": self.metrics.last_success.isoformat() if self.metrics.last_success else None,
            },
            "failure_threshold": self.failure_threshold,
            "reset_timeout": self.reset_timeout,
            "half_open_attempts": self.half_open_attempts
        }


class RetryStrategy:
    """استراتژی retry با exponential backoff و async sleep."""
    
    def __init__(
        self,
        max_retries: int = 3,
        base_delay: float = 1.0,
        max_delay: float = 60.0,
        jitter: bool = True,
        retry_on_exceptions: Optional[Tuple[Type[Exception], ...]] = None
    ):
        self.max_retries = max_retries
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.jitter = jitter
        self.retry_on_exceptions = retry_on_exceptions or (Exception,)
    
    async def execute(self, func: Callable, *args, **kwargs) -> Any:
        """تابع را با retry اجرا می‌کند."""
        last_exception = None
        
        for attempt in range(self.max_retries + 1):
            try:
                if asyncio.iscoroutinefunction(func):
                    return await func(*args, **kwargs)
                else:
                    # اجرای sync function در event loop
                    return await asyncio.get_event_loop().run_in_executor(None, func, *args, **kwargs)
                    
            except Exception as e:
                last_exception = e
                
                # چک کردن نوع exception
                if not isinstance(e, self.retry_on_exceptions):
                    logger.debug(f"Exception {type(e).__name__} not in retry list, not retrying")
                    raise
                
                # آخرین attempt
                if attempt == self.max_retries:
                    logger.warning(f"Max retries ({self.max_retries}) reached for {func.__name__}")
                    break
                
                # محاسبه delay
                delay = self._calculate_delay(attempt)
                
                # اضافه کردن jitter
                if self.jitter:
                    delay = self._add_jitter(delay)
                
                logger.info(
                    f"Retry attempt {attempt + 1}/{self.max_retries} "
                    f"after error: {type(e).__name__}: {str(e)[:100]}, "
                    f"waiting {delay:.2f}s before retry"
                )
                
                # استفاده از async sleep
                await asyncio.sleep(delay)
        
        # اگر به max_retries رسید
        raise MaxRetriesExceededError(
            f"Max retries ({self.max_retries}) exceeded for {func.__name__}",
            last_exception=last_exception
        ) from last_exception
    
    def _calculate_delay(self, attempt: int) -> float:
        """محاسبه delay با exponential backoff."""
        delay = self.base_delay * (2 ** attempt)
        return min(delay, self.max_delay)
    
    def _add_jitter(self, delay: float) -> float:
        """اضافه کردن jitter برای جلوگیری از thundering herd."""
        return delay * (0.5 + random.random())


class FallbackStrategy:
    """استراتژی fallback برای سرویس‌های خارجی با logging پیشرفته."""
    
    def __init__(
        self,
        primary_func: Callable,
        fallback_func: Callable,
        fallback_conditions: Optional[List[Callable[[Exception], bool]]] = None,
        service_name: str = "unknown"
    ):
        self.primary_func = primary_func
        self.fallback_func = fallback_func
        self.fallback_conditions = fallback_conditions or []
        self.service_name = service_name
        self.stats = {
            "primary_calls": 0,
            "primary_failures": 0,
            "fallback_calls": 0,
            "fallback_failures": 0,
            "last_fallback": None
        }
    
    async def execute(self, *args, **kwargs) -> Any:
        """اول primary، اگر شکست خورد fallback."""
        self.stats["primary_calls"] += 1
        
        try:
            logger.debug(f"[{self.service_name}] Attempting primary function execution")
            
            if asyncio.iscoroutinefunction(self.primary_func):
                result = await self.primary_func(*args, **kwargs)
            else:
                result = await asyncio.get_event_loop().run_in_executor(
                    None, self.primary_func, *args, **kwargs
                )
            
            logger.debug(f"[{self.service_name}] Primary function succeeded")
            return result
            
        except Exception as e:
            self.stats["primary_failures"] += 1
            logger.warning(f"[{self.service_name}] Primary function failed: {type(e).__name__}: {str(e)[:200]}")
            
            # چک کردن شرایط fallback
            if self._should_fallback(e):
                logger.info(f"[{self.service_name}] Conditions met, attempting fallback")
                self.stats["fallback_calls"] += 1
                self.stats["last_fallback"] = datetime.utcnow()
                
                try:
                    if asyncio.iscoroutinefunction(self.fallback_func):
                        result = await self.fallback_func(*args, **kwargs)
                    else:
                        result = await asyncio.get_event_loop().run_in_executor(
                            None, self.fallback_func, *args, **kwargs
                        )
                    
                    logger.info(f"[{self.service_name}] Fallback function succeeded")
                    return result
                    
                except Exception as fallback_error:
                    self.stats["fallback_failures"] += 1
                    logger.error(f"[{self.service_name}] Fallback also failed: {type(fallback_error).__name__}: {str(fallback_error)[:200]}")
                    
                    # Log full traceback for debugging
                    logger.debug(f"[{self.service_name}] Fallback traceback:", exc_info=True)
                    
                    # ایجاد combined exception
                    combined_message = (
                        f"Both primary and fallback failed for {self.service_name}. "
                        f"Primary: {type(e).__name__}: {str(e)[:100]}, "
                        f"Fallback: {type(fallback_error).__name__}: {str(fallback_error)[:100]}"
                    )
                    raise Exception(combined_message) from e
            
            # اگر شرایط fallback نیست، exception اصلی را می‌دهیم
            logger.debug(f"[{self.service_name}] Fallback conditions not met, raising original exception")
            raise
    
    def _should_fallback(self, exception: Exception) -> bool:
        """آیا باید fallback شود؟"""
        if not self.fallback_conditions:
            logger.debug(f"[{self.service_name}] No fallback conditions specified, using fallback")
            return True
        
        for condition in self.fallback_conditions:
            try:
                if condition(exception):
                    logger.debug(f"[{self.service_name}] Fallback condition matched: {condition.__name__ if hasattr(condition, '__name__') else condition}")
                    return True
            except Exception as e:
                logger.warning(f"[{self.service_name}] Error checking fallback condition: {e}")
        
        logger.debug(f"[{self.service_name}] No fallback conditions matched")
        return False
    
    def get_stats(self) -> Dict[str, Any]:
        """گرفتن آمار fallback."""
        return {
            **self.stats,
            "service_name": self.service_name,
            "primary_success_rate": (
                (self.stats["primary_calls"] - self.stats["primary_failures"]) / 
                max(1, self.stats["primary_calls"])
            ) if self.stats["primary_calls"] > 0 else 0,
            "fallback_success_rate": (
                (self.stats["fallback_calls"] - self.stats["fallback_failures"]) / 
                max(1, self.stats["fallback_calls"])
            ) if self.stats["fallback_calls"] > 0 else 0,
            "last_fallback": self.stats["last_fallback"].isoformat() if self.stats["last_fallback"] else None
        }


# ============================================================================
# Security Models (ادامه)
# ============================================================================

@dataclass
class ThreatIndicator:
    """Indicators of compromise (IOC)."""
    
    indicator_id: str
    threat_type: ThreatType
    value: str
    source: str
    confidence: float  # 0.0 to 1.0
    first_seen: datetime
    last_seen: datetime
    metadata: Dict[str, Any] = field(default_factory=dict)
    is_active: bool = True
    
    @classmethod
    def create(
        cls,
        threat_type: ThreatType,
        value: str,
        source: str,
        confidence: float = 0.5,
        **metadata
    ) -> ThreatIndicator:
        """Create new threat indicator."""
        now = datetime.utcnow()
        return cls(
            indicator_id=str(uuid.uuid4()),
            threat_type=threat_type,
            value=value,
            source=source,
            confidence=confidence,
            first_seen=now,
            last_seen=now,
            metadata=metadata
        )
    
    def update_seen(self) -> None:
        """Update last seen timestamp."""
        self.last_seen = datetime.utcnow()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "indicator_id": self.indicator_id,
            "threat_type": self.threat_type.value,
            "value": self.value,
            "source": self.source,
            "confidence": self.confidence,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "metadata": self.metadata,
            "is_active": self.is_active
        }


@dataclass
class IPReputation:
    """IP address reputation score."""
    
    ip_address: str
    reputation_score: float  # -1.0 to 1.0
    confidence: float  # 0.0 to 1.0
    threat_types: List[ThreatType]
    first_seen: datetime
    last_seen: datetime
    total_requests: int = 0
    malicious_requests: int = 0
    country_code: Optional[str] = None
    isp: Optional[str] = None
    is_vpn: Optional[bool] = None
    is_proxy: Optional[bool] = None
    is_tor: Optional[bool] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    @property
    def is_malicious(self) -> bool:
        """Check if IP is malicious."""
        return self.reputation_score < -0.5 and self.confidence > 0.7
    
    @property
    def is_suspicious(self) -> bool:
        """Check if IP is suspicious."""
        return -0.5 <= self.reputation_score < 0 and self.confidence > 0.5
    
    def update_reputation(self, is_malicious: bool) -> None:
        """Update reputation based on new event."""
        self.total_requests += 1
        if is_malicious:
            self.malicious_requests += 1
        
        # Update reputation score (simplified)
        malicious_ratio = self.malicious_requests / max(1, self.total_requests)
        self.reputation_score = -malicious_ratio
        
        # Update confidence (more data = higher confidence)
        self.confidence = min(1.0, self.total_requests / 100)
        
        self.last_seen = datetime.utcnow()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "ip_address": self.ip_address,
            "reputation_score": self.reputation_score,
            "confidence": self.confidence,
            "threat_types": [t.value for t in self.threat_types],
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "total_requests": self.total_requests,
            "malicious_requests": self.malicious_requests,
            "country_code": self.country_code,
            "isp": self.isp,
            "is_vpn": self.is_vpn,
            "is_proxy": self.is_proxy,
            "is_tor": self.is_tor,
            "is_malicious": self.is_malicious,
            "is_suspicious": self.is_suspicious,
            "metadata": self.metadata
        }


# ============================================================================
# Async Executor برای یکپارچه‌سازی async/sync
# ============================================================================

class AsyncExecutor:
    """مدیریت یکپارچه async/sync functions."""
    
    def __init__(self, max_workers: int = 10):
        self.executor = asyncio.get_event_loop()
        self._thread_pool = None
        if max_workers > 0:
            import concurrent.futures
            self._thread_pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
    
    async def run_sync(self, func: Callable, *args, **kwargs) -> Any:
        """اجرای synchronous function در thread pool."""
        if self._thread_pool:
            return await asyncio.get_event_loop().run_in_executor(
                self._thread_pool,
                lambda: func(*args, **kwargs)
            )
        else:
            # اگر thread pool نداریم، در event loop اجرا شود
            return func(*args, **kwargs)
    
    async def run_async(self, func: Callable, *args, **kwargs) -> Any:
        """اجرای async function."""
        if asyncio.iscoroutinefunction(func):
            return await func(*args, **kwargs)
        else:
            # اگر sync بود، در thread pool اجرا شود
            return await self.run_sync(func, *args, **kwargs)
    
    def shutdown(self) -> None:
        """پاکسازی منابع."""
        if self._thread_pool:
            self._thread_pool.shutdown(wait=True)


# ============================================================================
# Integrated Resilient Service
# ============================================================================

class ResilientThreatIntelligenceService(ABC):
    """Abstract base class با resiliency."""
    
    @abstractmethod
    async def check_ip_reputation(self, ip_address: str) -> IPReputation:
        """Check IP address reputation with resiliency."""
        pass
    
    @abstractmethod
    async def check_email_reputation(self, email: str) -> Dict[str, Any]:
        """Check email reputation with resiliency."""
        pass
    
    @abstractmethod
    async def submit_threat_indicator(self, indicator: ThreatIndicator) -> None:
        """Submit threat indicator with resiliency."""
        pass


class CompositeThreatIntelligenceService(ResilientThreatIntelligenceService):
    """سرویس threat intelligence با قابلیت‌های resiliency کامل."""
    
    def __init__(
        self,
        primary_service: Any,
        fallback_service: Any,
        circuit_breaker_config: Optional[Dict[str, Any]] = None,
        retry_config: Optional[Dict[str, Any]] = None
    ):
        self.primary_service = primary_service
        self.fallback_service = fallback_service
        
        # پیکربندی circuit breaker
        circuit_breaker_config = circuit_breaker_config or {}
        self.ip_check_breaker = CircuitBreaker(
            name="ip_reputation_check",
            failure_threshold=circuit_breaker_config.get("failure_threshold", 5),
            reset_timeout=circuit_breaker_config.get("reset_timeout", 60)
        )
        
        # پیکربندی retry
        retry_config = retry_config or {}
        self.retry_strategy = RetryStrategy(
            max_retries=retry_config.get("max_retries", 3),
            base_delay=retry_config.get("base_delay", 1.0),
            max_delay=retry_config.get("max_delay", 30.0),
            retry_on_exceptions=(
                ConnectionError,
                TimeoutError,
                CircuitBreakerOpenError
            )
        )
        
        # Fallback strategy با logging پیشرفته
        self.fallback_strategy = FallbackStrategy(
            primary_func=self._primary_check_ip,
            fallback_func=self._fallback_check_ip,
            fallback_conditions=[
                lambda e: isinstance(e, (ConnectionError, TimeoutError)),
                lambda e: "timeout" in str(e).lower(),
                lambda e: "connection" in str(e).lower(),
                lambda e: "circuit" in str(e).lower(),
            ],
            service_name="ip_reputation_check"
        )
        
        # جمع‌آوری آمار
        self.stats = defaultdict(int)
    
    async def check_ip_reputation(self, ip_address: str) -> IPReputation:
        """Check IP reputation با resiliency کامل."""
        self.stats["ip_checks"] += 1
        
        try:
            # ترکیب تمام pattern‌های resiliency
            result = await self.retry_strategy.execute(
                lambda: self.ip_check_breaker.execute(
                    self.fallback_strategy.execute,
                    ip_address
                )
            )
            
            self.stats["ip_checks_success"] += 1
            return result
            
        except Exception as e:
            self.stats["ip_checks_failed"] += 1
            logger.error(f"All resilience mechanisms failed for IP check {ip_address}: {type(e).__name__}: {str(e)[:200]}")
            
            # بازگشت به مقدار default
            return self._create_default_reputation(ip_address)
    
    async def _primary_check_ip(self, ip_address: str) -> IPReputation:
        """سرویس اصلی."""
        if hasattr(self.primary_service, 'check_ip_reputation'):
            return await self.primary_service.check_ip_reputation(ip_address)
        raise NotImplementedError("Primary service doesn't support IP reputation checks")
    
    async def _fallback_check_ip(self, ip_address: str) -> IPReputation:
        """سرویس fallback."""
        if hasattr(self.fallback_service, 'check_ip_reputation'):
            return await self.fallback_service.check_ip_reputation(ip_address)
        raise NotImplementedError("Fallback service doesn't support IP reputation checks")
    
    def _create_default_reputation(self, ip_address: str) -> IPReputation:
        """ایجاد reputation پیش‌فرض در صورت شکست کامل."""
        return IPReputation(
            ip_address=ip_address,
            reputation_score=0.0,
            confidence=0.1,
            threat_types=[],
            first_seen=datetime.utcnow(),
            last_seen=datetime.utcnow(),
            metadata={
                "source": "default_fallback",
                "error": "All resilience mechanisms failed",
                "timestamp": datetime.utcnow().isoformat()
            }
        )
    
    async def check_email_reputation(self, email: str) -> Dict[str, Any]:
        """Check email reputation با resiliency."""
        self.stats["email_checks"] += 1
        
        try:
            # استفاده از retry strategy
            result = await self.retry_strategy.execute(
                lambda: self.primary_service.check_email_reputation(email)
            )
            
            self.stats["email_checks_success"] += 1
            return result
            
        except Exception as e:
            self.stats["email_checks_failed"] += 1
            logger.error(f"Failed to check email reputation {email}: {e}")
            
            # Fallback به مقادیر پیش‌فرض
            return {
                "email": email,
                "is_malicious": False,
                "reputation_score": 0.0,
                "confidence": 0.1,
                "source": "fallback",
                "error": str(e)[:100]
            }
    
    async def submit_threat_indicator(self, indicator: ThreatIndicator) -> None:
        """Submit threat indicator با resiliency."""
        self.stats["indicators_submitted"] += 1
        
        try:
            await self.retry_strategy.execute(
                lambda: self.primary_service.submit_threat_indicator(indicator)
            )
            
            self.stats["indicators_success"] += 1
            logger.info(f"Successfully submitted threat indicator: {indicator.threat_type.value}")
            
        except Exception as e:
            self.stats["indicators_failed"] += 1
            logger.error(f"Failed to submit threat indicator: {e}")
            
            # تلاش با fallback service
            try:
                if hasattr(self.fallback_service, 'submit_threat_indicator'):
                    await self.fallback_service.submit_threat_indicator(indicator)
                    logger.info(f"Submitted threat indicator via fallback: {indicator.threat_type.value}")
            except Exception as fallback_error:
                logger.error(f"Fallback also failed for threat indicator: {fallback_error}")
    
    def get_stats(self) -> Dict[str, Any]:
        """گرفتن آمار سرویس."""
        fallback_stats = self.fallback_strategy.get_stats() if hasattr(self.fallback_strategy, 'get_stats') else {}
        breaker_stats = self.ip_check_breaker.get_status() if hasattr(self.ip_check_breaker, 'get_status') else {}
        
        return {
            "service_stats": dict(self.stats),
            "fallback_stats": fallback_stats,
            "circuit_breaker_stats": breaker_stats,
            "success_rate": (
                (self.stats.get("ip_checks_success", 0) + self.stats.get("email_checks_success", 0)) / 
                max(1, self.stats.get("ip_checks", 0) + self.stats.get("email_checks", 0))
            ) if (self.stats.get("ip_checks", 0) + self.stats.get("email_checks", 0)) > 0 else 0
        }


# ============================================================================
# Example Usage برای تست
# ============================================================================

async def example_improved_system():
    """Example of using the improved security system."""
    
    print("=" * 60)
    print("IMPROVED SECURITY SYSTEM WITH RESILIENCY PATTERNS")
    print("=" * 60)
    
    # ایجاد سرویس‌های پایه
    class MockPrimaryService:
        async def check_ip_reputation(self, ip_address: str) -> IPReputation:
            # شبیه‌سازی تاخیر
            await asyncio.sleep(0.1)
            if ip_address == "192.168.1.100":
                return IPReputation(
                    ip_address=ip_address,
                    reputation_score=-0.8,
                    confidence=0.9,
                    threat_types=[ThreatType.IP_REPUTATION],
                    first_seen=datetime.utcnow(),
                    last_seen=datetime.utcnow()
                )
            return IPReputation(
                ip_address=ip_address,
                reputation_score=0.0,
                confidence=0.5,
                threat_types=[],
                first_seen=datetime.utcnow(),
                last_seen=datetime.utcnow()
            )
        
        async def check_email_reputation(self, email: str) -> Dict[str, Any]:
            await asyncio.sleep(0.05)
            return {
                "email": email,
                "is_malicious": "attacker" in email,
                "reputation_score": -0.5 if "attacker" in email else 0.0,
                "confidence": 0.8
            }
        
        async def submit_threat_indicator(self, indicator: ThreatIndicator) -> None:
            await asyncio.sleep(0.05)
            print(f"    Mock: Submitted indicator: {indicator.threat_type.value}")
    
    class MockFallbackService:
        async def check_ip_reputation(self, ip_address: str) -> IPReputation:
            # Fallback ساده
            return IPReputation(
                ip_address=ip_address,
                reputation_score=0.0,
                confidence=0.3,
                threat_types=[],
                first_seen=datetime.utcnow(),
                last_seen=datetime.utcnow(),
                metadata={"source": "fallback"}
            )
        
        async def submit_threat_indicator(self, indicator: ThreatIndicator) -> None:
            print(f"    Fallback: Submitted indicator: {indicator.threat_type.value}")
    
    # ایجاد سرویس resiliency
    resilient_service = CompositeThreatIntelligenceService(
        primary_service=MockPrimaryService(),
        fallback_service=MockFallbackService(),
        circuit_breaker_config={
            "failure_threshold": 3,
            "reset_timeout": 30
        },
        retry_config={
            "max_retries": 2,
            "base_delay": 0.5,
            "max_delay": 5.0
        }
    )
    
    print("\n1. Testing normal IP check...")
    result1 = await resilient_service.check_ip_reputation("192.168.1.1")
    print(f"   Result: Score={result1.reputation_score}, Confidence={result1.confidence}")
    
    print("\n2. Testing malicious IP check...")
    result2 = await resilient_service.check_ip_reputation("192.168.1.100")
    print(f"   Result: Score={result2.reputation_score}, Is malicious={result2.is_malicious}")
    
    print("\n3. Testing email check...")
    result3 = await resilient_service.check_email_reputation("user@example.com")
    print(f"   Result: Is malicious={result3.get('is_malicious', False)}")
    
    print("\n4. Testing threat indicator submission...")
    indicator = ThreatIndicator.create(
        threat_type=ThreatType.BRUTE_FORCE,
        value="192.168.1.50",
        source="test",
        confidence=0.8
    )
    await resilient_service.submit_threat_indicator(indicator)
    
    print("\n5. Getting system stats...")
    stats = resilient_service.get_stats()
    print(f"   IP checks: {stats['service_stats'].get('ip_checks', 0)}")
    print(f"   Success rate: {stats['success_rate']:.2%}")
    
    print("\n6. Testing circuit breaker status...")
    breaker_status = resilient_service.ip_check_breaker.get_status()
    print(f"   Circuit breaker state: {breaker_status['state']}")
    print(f"   Failures: {breaker_status['metrics']['failures']}")
    
    print("\n7. Testing fallback strategy stats...")
    fallback_stats = resilient_service.fallback_strategy.get_stats()
    print(f"   Primary calls: {fallback_stats['primary_calls']}")
    print(f"   Primary success rate: {fallback_stats['primary_success_rate']:.2%}")
    
    # تست simulated failure
    print("\n8. Simulating service failures...")
    
    class FailingService:
        call_count = 0
        
        async def check_ip_reputation(self, ip_address: str) -> IPReputation:
            self.call_count += 1
            if self.call_count <= 2:  # دو بار اول fail شود
                raise ConnectionError("Simulated connection error")
            
            # بعداً success شود
            return IPReputation(
                ip_address=ip_address,
                reputation_score=0.0,
                confidence=0.5,
                threat_types=[],
                first_seen=datetime.utcnow(),
                last_seen=datetime.utcnow()
            )
    
    failing_service = CompositeThreatIntelligenceService(
        primary_service=FailingService(),
        fallback_service=MockFallbackService(),
        circuit_breaker_config={
            "failure_threshold": 2,
            "reset_timeout": 10
        }
    )
    
    try:
        # این باید fallback شود
        result = await failing_service.check_ip_reputation("10.0.0.1")
        print(f"   After failure: Got result with source={result.metadata.get('source', 'unknown')}")
    except Exception as e:
        print(f"   Error: {type(e).__name__}")
    
    print("\n" + "=" * 60)
    print("RESILIENCY PATTERNS DEMONSTRATION COMPLETE")
    print("=" * 60)


if __name__ == "__main__":
    # پیکربندی logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # اجرای مثال
    asyncio.run(example_improved_system())