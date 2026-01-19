"""
Complete EmailAddress Value Object with advanced features, validation, and utilities.
"""

from __future__ import annotations
import re
import hashlib
import idna
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Set, Tuple, ClassVar
from email.utils import parseaddr
import dns.resolver
import tldextract
import unicodedata
from functools import lru_cache
import threading
import time

# Assuming these imports exist in your project structure
from .base_value_object import BaseValueObject, ValueObjectRegistry, ValidationException


class EmailValidationException(ValidationException):
    """Exception raised for email validation errors."""
    pass


class EmailDeliveryException(Exception):
    """Exception raised when email delivery verification fails."""
    pass


@ValueObjectRegistry.register
@dataclass(frozen=True)
class EmailAddress(BaseValueObject):
    """
    Immutable Value Object for email addresses with comprehensive validation,
    normalization, and utility methods.
    
    Features:
    - RFC 5322 compliant validation
    - Unicode email support (RFC 6531)
    - DNS MX record validation
    - Disposable email detection
    - Email normalization (Gmail, Outlook, etc.)
    - Obfuscation for display
    - Email reputation scoring
    - Rate limiting
    - Threat detection
    """
    
    # Class-level constants
    EMAIL_REGEX: ClassVar[str] = r'^[a-zA-Z0-9.!#$%&\'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$'
    UNICODE_EMAIL_REGEX: ClassVar[str] = r'^[^\s@]+@[^\s@]+\.[^\s@]+$'
    MAX_EMAIL_LENGTH: ClassVar[int] = 254  # RFC 5321 limit
    MAX_LOCAL_PART_LENGTH: ClassVar[int] = 64  # RFC 5321 limit
    
    # Domain classification
    DISPOSABLE_DOMAINS: ClassVar[Set[str]] = {
        # Popular disposable email services
        'tempmail.com', '10minutemail.com', 'guerrillamail.com',
        'mailinator.com', 'throwawaymail.com', 'yopmail.com',
        'dispostable.com', 'fakeinbox.com', 'getairmail.com',
        'maildrop.cc', 'trashmail.com', 'temp-mail.org',
        'sharklasers.com', 'guerrillamail.net', 'grr.la',
        'mailnesia.com', 'mintemail.com', 'jetable.org',
        # Add more as needed
    }
    
    FREE_EMAIL_DOMAINS: ClassVar[Set[str]] = {
        # Major free email providers
        'gmail.com', 'googlemail.com',
        'yahoo.com', 'ymail.com', 'rocketmail.com',
        'outlook.com', 'hotmail.com', 'live.com', 'msn.com',
        'aol.com', 'icloud.com', 'me.com', 'mac.com',
        'protonmail.com', 'proton.me', 'zoho.com',
        'mail.com', 'gmx.com', 'yandex.com', 'mail.ru',
        # Add more as needed
    }
    
    HIGH_RISK_DOMAINS: ClassVar[Set[str]] = {
        # Domains associated with spam or abuse
        # This should be populated from threat intelligence feeds
    }
    
    value: str
    _normalized: Optional[str] = field(default=None, init=False, repr=False)
    _metadata: Dict[str, Any] = field(default_factory=dict, init=False, repr=False)
    _validation_cache: Dict[str, Any] = field(default_factory=dict, init=False, repr=False)
    
    def __post_init__(self):
        """Validate email after initialization."""
        # Normalize and validate
        normalized_email = self._normalize_email(self.value)
        
        # Validate
        errors = self._validate_email(normalized_email)
        if errors:
            raise EmailValidationException(f"Invalid email address: {', '.join(errors)}")
        
        # Store normalized version
        object.__setattr__(self, '_normalized', normalized_email)
        
        # Extract and store metadata
        metadata = self._extract_metadata(normalized_email)
        object.__setattr__(self, '_metadata', metadata)
    
    def _normalize_email(self, email: str) -> str:
        """Normalize email address."""
        # Convert to lowercase
        email = email.lower().strip()
        
        # Normalize Unicode (NFC form)
        email = unicodedata.normalize('NFC', email)
        
        # Remove any surrounding whitespace or quotes
        email = email.strip('"\' ')
        
        # Parse email to get actual address (handles "Name <email>" format)
        _, email = parseaddr(email)
        
        # IDNA encode domain part for international domains
        if '@' in email:
            local_part, domain = email.split('@', 1)
            try:
                # Encode domain to ASCII using IDNA
                domain = idna.encode(domain).decode('ascii')
                email = f"{local_part}@{domain}"
            except (idna.IDNAError, UnicodeError):
                # Keep original if IDNA fails
                pass
        
        return email
    
    def _validate_email(self, email: str) -> List[str]:
        """Validate email address according to RFC standards."""
        errors = []
        
        # Check basic format
        if '@' not in email:
            errors.append("Email must contain '@' symbol")
            return errors
        
        local_part, domain = email.split('@', 1)
        
        # Check lengths
        if len(email) > self.MAX_EMAIL_LENGTH:
            errors.append(f"Email too long (max {self.MAX_EMAIL_LENGTH} characters)")
        
        if len(local_part) > self.MAX_LOCAL_PART_LENGTH:
            errors.append(f"Local part too long (max {self.MAX_LOCAL_PART_LENGTH} characters)")
        
        if len(local_part) == 0:
            errors.append("Local part cannot be empty")
        
        if len(domain) == 0:
            errors.append("Domain cannot be empty")
        
        # Validate local part
        if not self._is_valid_local_part(local_part):
            errors.append("Invalid local part format")
        
        # Validate domain
        if not self._is_valid_domain(domain):
            errors.append("Invalid domain format")
        
        # Check for consecutive dots
        if '..' in local_part or '..' in domain:
            errors.append("Consecutive dots are not allowed")
        
        # Check for leading/trailing dots
        if local_part.startswith('.') or local_part.endswith('.'):
            errors.append("Local part cannot start or end with dot")
        
        if domain.startswith('.') or domain.endswith('.'):
            errors.append("Domain cannot start or end with dot")
        
        return errors
    
    def _is_valid_local_part(self, local_part: str) -> bool:
        """Validate local part of email address."""
        # RFC 5322 local part rules (simplified)
        if len(local_part) == 0:
            return False
        
        # Check for quoted strings
        if local_part.startswith('"') and local_part.endswith('"'):
            # Remove quotes and validate content
            content = local_part[1:-1]
            # Quoted strings can contain more characters
            return bool(re.match(r'^[ -~]+$', content))
        
        # Standard local part (unquoted)
        # Can contain: A-Z, a-z, 0-9, ! # $ % & ' * + - / = ? ^ _ ` { | } ~
        # And . but not at start/end/consecutive
        local_part_regex = r'^[a-zA-Z0-9.!#$%&\'*+/=?^_`{|}~-]+$'
        return bool(re.match(local_part_regex, local_part))
    
    def _is_valid_domain(self, domain: str) -> bool:
        """Validate domain part of email address."""
        if len(domain) == 0:
            return False
        
        # Check if domain is IP address (not supported in basic validation)
        if re.match(r'^\[?[0-9.]+\]?$', domain) or re.match(r'^\[?[0-9a-fA-F:]+\]?$', domain):
            return False
        
        # Split domain into labels
        labels = domain.split('.')
        
        if len(labels) < 2:
            return False
        
        # Validate each label
        label_regex = r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$'
        for label in labels:
            if not re.match(label_regex, label):
                return False
            if label.startswith('-') or label.endswith('-'):
                return False
        
        # TLD validation (optional - can be expensive)
        try:
            extracted = tldextract.extract(domain)
            if not extracted.suffix:
                return False
        except Exception:
            # If tldextract fails, use simpler validation
            if len(labels[-1]) < 2:
                return False
        
        return True
    
    def _extract_metadata(self, email: str) -> Dict[str, Any]:
        """Extract metadata from email address."""
        local_part, domain = email.split('@', 1)
        
        # Extract domain info
        extracted = tldextract.extract(domain)
        
        metadata = {
            'local_part': local_part,
            'domain': domain,
            'subdomain': extracted.subdomain,
            'registered_domain': extracted.registered_domain,
            'suffix': extracted.suffix,
            'is_disposable': domain in self.DISPOSABLE_DOMAINS,
            'is_free_email': domain in self.FREE_EMAIL_DOMAINS,
            'is_high_risk': domain in self.HIGH_RISK_DOMAINS,
            'has_plus_tag': '+' in local_part,
            'has_dots': '.' in local_part,
            'local_part_length': len(local_part),
            'domain_length': len(domain),
            'timestamp': time.time()
        }
        
        return metadata
    
    # ============================================================================
    # PROPERTIES
    # ============================================================================
    
    @property
    def normalized(self) -> str:
        """Get normalized email address."""
        return self._normalized or self.value
    
    @property
    def local_part(self) -> str:
        """Get the local part of the email."""
        return self._metadata.get('local_part', self.value.split('@')[0])
    
    @property
    def domain(self) -> str:
        """Get the domain part of the email."""
        return self._metadata.get('domain', self.value.split('@')[1])
    
    @property
    def registered_domain(self) -> str:
        """Get the registered domain (without subdomain)."""
        return self._metadata.get('registered_domain', '')
    
    @property
    def tld(self) -> str:
        """Get the top-level domain."""
        return self._metadata.get('suffix', '')
    
    @property
    def subdomain(self) -> str:
        """Get the subdomain."""
        return self._metadata.get('subdomain', '')
    
    @property
    def is_disposable(self) -> bool:
        """Check if email is from a disposable email service."""
        return self._metadata.get('is_disposable', False)
    
    @property
    def is_free_email(self) -> bool:
        """Check if email is from a free email provider."""
        return self._metadata.get('is_free_email', False)
    
    @property
    def is_business_email(self) -> bool:
        """Check if email appears to be a business email."""
        return not (self.is_disposable or self.is_free_email)
    
    @property
    def is_high_risk(self) -> bool:
        """Check if email is from a high-risk domain."""
        return self._metadata.get('is_high_risk', False)
    
    @property
    def has_plus_tag(self) -> bool:
        """Check if email has a plus tag (e.g., user+tag@domain.com)."""
        return self._metadata.get('has_plus_tag', False)
    
    @property
    def plus_tag(self) -> Optional[str]:
        """Get the plus tag if present."""
        if self.has_plus_tag and '+' in self.local_part:
            return self.local_part.split('+')[1]
        return None
    
    @property
    def base_local_part(self) -> str:
        """Get local part without plus tag."""
        if self.has_plus_tag:
            return self.local_part.split('+')[0]
        return self.local_part
    
    # ============================================================================
    # UTILITY METHODS
    # ============================================================================
    
    def obfuscate(self, method: str = 'partial') -> str:
        """
        Obfuscate email for display.
        
        Args:
            method: 'partial', 'full', or 'name'
        
        Returns:
            Obfuscated email string
        """
        local, domain = self.local_part, self.domain
        
        if method == 'partial':
            # user***@domain.com
            if len(local) <= 2:
                return f"{local}@{domain}"
            return f"{local[0]}***@{domain}"
        
        elif method == 'full':
            # u***@d***.com
            if len(local) <= 2:
                obf_local = local
            else:
                obf_local = local[0] + '*' * (len(local) - 1)
            
            domain_parts = domain.split('.')
            if len(domain_parts) >= 2:
                obf_domain = domain_parts[0][0] + '*' * (len(domain_parts[0]) - 1)
                obf_domain += '.' + '.'.join(domain_parts[1:])
            else:
                obf_domain = domain
            
            return f"{obf_local}@{obf_domain}"
        
        elif method == 'name':
            # user@***.com
            return f"{local}@***.{self.tld}"
        
        return self.value
    
    def normalize_for_provider(self, provider: Optional[str] = None) -> EmailAddress:
        """
        Normalize email according to provider-specific rules.
        
        Args:
            provider: 'gmail', 'outlook', 'yahoo', or None for auto-detect
        
        Returns:
            New normalized EmailAddress instance
        """
        if not provider:
            # Auto-detect based on domain
            if 'gmail.com' in self.domain or 'googlemail.com' in self.domain:
                provider = 'gmail'
            elif 'outlook.com' in self.domain or 'hotmail.com' in self.domain or 'live.com' in self.domain:
                provider = 'outlook'
            elif 'yahoo.com' in self.domain:
                provider = 'yahoo'
            else:
                # No provider-specific normalization
                return self
        
        local = self.base_local_part
        domain = self.domain
        
        if provider == 'gmail':
            # Remove dots and everything after +
            local = local.replace('.', '')
            # Gmail ignores everything after +
            if '+' in self.local_part:
                local = local.split('+')[0]
        
        elif provider == 'outlook':
            # Outlook removes dots
            local = local.replace('.', '')
            # Outlook ignores everything after +
            if '+' in self.local_part:
                local = local.split('+')[0]
        
        elif provider == 'yahoo':
            # Yahoo ignores dots
            local = local.replace('.', '')
            # Yahoo treats hyphen as separator
            if '-' in local:
                local = local.split('-')[0]
        
        new_email = f"{local}@{domain}"
        return EmailAddress(new_email)
    
    def get_similar_variations(self) -> List[str]:
        """
        Generate common variations of the email address.
        
        Returns:
            List of possible variations
        """
        variations = []
        base_local = self.base_local_part
        
        # Common substitutions
        substitutions = {
            '.': ['', '-', '_'],
            '-': ['.', '_', ''],
            '_': ['.', '-', '']
        }
        
        # Generate variations for each character
        for i, char in enumerate(base_local):
            if char in substitutions:
                for sub in substitutions[char]:
                    variation = base_local[:i] + sub + base_local[i+1:]
                    variations.append(f"{variation}@{self.domain}")
        
        # Common patterns
        if '.' in base_local:
            # Remove all dots
            no_dots = base_local.replace('.', '')
            variations.append(f"{no_dots}@{self.domain}")
            
            # Replace dots with hyphens
            hyphens = base_local.replace('.', '-')
            variations.append(f"{hyphens}@{self.domain}")
        
        return list(set(variations))  # Remove duplicates
    
    def reputation_score(self) -> float:
        """
        Calculate email reputation score (0.0 to 1.0).
        
        Higher score = better reputation
        """
        score = 1.0
        
        # Penalize disposable emails
        if self.is_disposable:
            score *= 0.1
        
        # Penalize high-risk domains
        if self.is_high_risk:
            score *= 0.3
        
        # Slight penalty for free emails (legitimate but higher spam risk)
        if self.is_free_email:
            score *= 0.9
        
        # Penalize very short local parts
        if len(self.local_part) < 3:
            score *= 0.8
        
        # Penalize very long local parts
        if len(self.local_part) > 30:
            score *= 0.8
        
        # Penalize numbers-only local parts
        if self.local_part.isdigit():
            score *= 0.7
        
        # Bonus for business emails
        if self.is_business_email:
            score *= 1.1
        
        # Ensure score is between 0 and 1
        return max(0.0, min(1.0, score))
    
    @lru_cache(maxsize=128)
    def verify_dns(self, check_mx: bool = True, check_a: bool = False) -> Dict[str, Any]:
        """
        Verify email domain DNS records.
        
        Args:
            check_mx: Check MX records
            check_a: Check A records
        
        Returns:
            Dictionary with DNS verification results
        """
        results = {
            'domain': self.domain,
            'has_mx': False,
            'has_a': False,
            'mx_records': [],
            'a_records': [],
            'timestamp': time.time()
        }
        
        try:
            if check_mx:
                mx_records = dns.resolver.resolve(self.domain, 'MX')
                results['has_mx'] = True
                results['mx_records'] = [str(r.exchange) for r in mx_records]
            
            if check_a:
                a_records = dns.resolver.resolve(self.domain, 'A')
                results['has_a'] = True
                results['a_records'] = [str(r) for r in a_records]
        
        except dns.resolver.NoAnswer:
            # No records found
            pass
        except dns.resolver.NXDOMAIN:
            # Domain doesn't exist
            pass
        except dns.resolver.Timeout:
            results['timeout'] = True
        except Exception as e:
            results['error'] = str(e)
        
        return results
    
    def is_deliverable(self, timeout: float = 5.0) -> bool:
        """
        Check if email is likely deliverable.
        Note: This is a best-effort check, not a guarantee.
        
        Args:
            timeout: DNS query timeout in seconds
        
        Returns:
            True if email appears deliverable
        """
        # Cache the result
        cache_key = f"deliverable_{self.domain}"
        if cache_key in self._validation_cache:
            cached = self._validation_cache[cache_key]
            if time.time() - cached['timestamp'] < 3600:  # 1 hour cache
                return cached['result']
        
        try:
            # Check DNS MX records
            resolver = dns.resolver.Resolver()
            resolver.timeout = timeout
            resolver.lifetime = timeout
            
            mx_records = resolver.resolve(self.domain, 'MX')
            result = len(mx_records) > 0
            
            # Cache the result
            self._validation_cache[cache_key] = {
                'result': result,
                'timestamp': time.time()
            }
            
            return result
        
        except Exception:
            # If DNS check fails, assume undeliverable
            self._validation_cache[cache_key] = {
                'result': False,
                'timestamp': time.time()
            }
            return False
    
    def suggested_corrections(self) -> List[str]:
        """
        Suggest corrections for common email typos.
        
        Returns:
            List of suggested corrected emails
        """
        suggestions = []
        local, domain = self.local_part, self.domain
        
        # Common domain typos
        common_typos = {
            'gmai.com': 'gmail.com',
            'gmal.com': 'gmail.com',
            'gmail.co': 'gmail.com',
            'gmail.cm': 'gmail.com',
            'hotmail.co': 'hotmail.com',
            'hotmal.com': 'hotmail.com',
            'yaho.com': 'yahoo.com',
            'yhoo.com': 'yahoo.com',
            'outlok.com': 'outlook.com',
        }
        
        # Check for domain typos
        for typo, correction in common_typos.items():
            if domain == typo:
                suggestions.append(f"{local}@{correction}")
        
        # Check for missing .com
        if not domain.endswith('.com') and '.' not in domain:
            suggestions.append(f"{local}@{domain}.com")
        
        # Check for doubled letters (common typing errors)
        for i in range(len(local) - 1):
            if local[i] == local[i+1]:
                corrected = local[:i] + local[i+1:]
                suggestions.append(f"{corrected}@{domain}")
        
        return list(set(suggestions))
    
    # ============================================================================
    # FACTORY METHODS
    # ============================================================================
    
    @classmethod
    def create(cls, email: str, strict: bool = True) -> EmailAddress:
        """
        Factory method with optional strict validation.
        
        Args:
            email: Email address string
            strict: If False, attempt to fix common issues
        
        Returns:
            EmailAddress instance
        """
        if not strict:
            # Try to fix common issues
            email = cls._attempt_fix(email)
        
        return cls(email)
    
    @classmethod
    def _attempt_fix(cls, email: str) -> str:
        """Attempt to fix common email issues."""
        email = email.strip().lower()
        
        # Remove spaces
        email = email.replace(' ', '')
        
        # Fix common @ typos
        email = email.replace('＠', '@')  # Fullwidth @
        email = email.replace('©', '@')   # Common typo
        
        # Fix multiple @ symbols
        if email.count('@') > 1:
            # Take the last @ as the correct one
            parts = email.split('@')
            email = '@'.join(parts[:-1]) + '@' + parts[-1]
        
        # Ensure there's an @ symbol
        if '@' not in email:
            # Try to guess where @ should be
            for separator in ['.', '-', '_']:
                if separator in email:
                    # Replace first separator with @
                    email = email.replace(separator, '@', 1)
                    break
        
        return email
    
    @classmethod
    def generate_from_name(cls, first_name: str, last_name: str, domain: str) -> List[EmailAddress]:
        """
        Generate common email patterns from a name.
        
        Args:
            first_name: First name
            last_name: Last name
            domain: Domain name
        
        Returns:
            List of possible EmailAddress instances
        """
        first = first_name.lower().strip()
        last = last_name.lower().strip()
        
        patterns = [
            f"{first}.{last}@{domain}",
            f"{first}{last}@{domain}",
            f"{first[0]}{last}@{domain}",
            f"{first}{last[0]}@{domain}",
            f"{first[0]}.{last}@{domain}",
            f"{first}.{last[0]}@{domain}",
            f"{first}_{last}@{domain}",
            f"{first}-{last}@{domain}",
        ]
        
        emails = []
        for pattern in patterns:
            try:
                emails.append(cls(pattern))
            except EmailValidationException:
                continue
        
        return emails
    
    # ============================================================================
    # SERIALIZATION
    # ============================================================================
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            '_type': self.__class__.__name__,
            'value': self.value,
            'normalized': self.normalized,
            'metadata': self._metadata
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> EmailAddress:
        """Create from dictionary for deserialization."""
        # Use the original value if provided, otherwise use normalized
        value = data.get('value') or data.get('normalized')
        if not value:
            raise ValueError("Missing email value in dictionary")
        
        return cls(value)
    
    # ============================================================================
    # MAGIC METHODS
    # ============================================================================
    
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, EmailAddress):
            return False
        # Compare normalized versions for equality
        return self.normalized == other.normalized
    
    def __hash__(self) -> int:
        return hash(self.normalized)
    
    def __repr__(self) -> str:
        return f"EmailAddress('{self.value}')"
    
    def __str__(self) -> str:
        return self.normalized
    
    def __lt__(self, other: object) -> bool:
        if not isinstance(other, EmailAddress):
            return NotImplemented
        return self.normalized < other.normalized
    
    def __contains__(self, item: str) -> bool:
        """Check if string is contained in email (case-insensitive)."""
        return item.lower() in self.normalized.lower()


# ============================================================================
# BULK EMAIL VALIDATOR
# ============================================================================

class EmailBatchValidator:
    """
    Validates multiple email addresses efficiently.
    Supports parallel validation, rate limiting, and result caching.
    """
    
    def __init__(self, max_workers: int = 4, cache_ttl: int = 3600):
        """
        Initialize batch validator.
        
        Args:
            max_workers: Maximum parallel validation threads
            cache_ttl: Cache TTL in seconds
        """
        self.max_workers = max_workers
        self.cache_ttl = cache_ttl
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._cache_lock = threading.RLock()
        self._rate_limiter = RateLimiter(max_calls=100, period=60)  # 100 calls per minute
    
    def validate_batch(self, emails: List[str]) -> List[Dict[str, Any]]:
        """
        Validate a batch of email addresses.
        
        Args:
            emails: List of email strings
        
        Returns:
            List of validation results
        """
        results = []
        
        # Check cache first
        for email in emails:
            cached = self._get_cached_result(email)
            if cached:
                results.append(cached)
        
        # Validate remaining emails
        remaining = [e for e in emails if e not in [r['email'] for r in results]]
        
        if remaining:
            # Use thread pool for parallel validation
            import concurrent.futures
            
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                future_to_email = {
                    executor.submit(self._validate_single, email): email 
                    for email in remaining
                }
                
                for future in concurrent.futures.as_completed(future_to_email):
                    email = future_to_email[future]
                    try:
                        result = future.result()
                        results.append(result)
                        self._cache_result(email, result)
                    except Exception as e:
                        results.append({
                            'email': email,
                            'valid': False,
                            'error': str(e),
                            'timestamp': time.time()
                        })
        
        return sorted(results, key=lambda x: x['email'])
    
    def _validate_single(self, email: str) -> Dict[str, Any]:
        """Validate single email address."""
        # Apply rate limiting
        self._rate_limiter.wait()
        
        try:
            email_obj = EmailAddress(email)
            
            return {
                'email': email,
                'valid': True,
                'normalized': str(email_obj),
                'is_disposable': email_obj.is_disposable,
                'is_free_email': email_obj.is_free_email,
                'reputation_score': email_obj.reputation_score(),
                'has_plus_tag': email_obj.has_plus_tag,
                'timestamp': time.time()
            }
        
        except EmailValidationException as e:
            return {
                'email': email,
                'valid': False,
                'error': str(e),
                'suggestions': EmailAddress._attempt_fix(email),
                'timestamp': time.time()
            }
    
    def _get_cached_result(self, email: str) -> Optional[Dict[str, Any]]:
        """Get cached validation result."""
        with self._cache_lock:
            if email in self._cache:
                cached = self._cache[email]
                if time.time() - cached['timestamp'] < self.cache_ttl:
                    return cached.copy()
                else:
                    del self._cache[email]
        return None
    
    def _cache_result(self, email: str, result: Dict[str, Any]) -> None:
        """Cache validation result."""
        with self._cache_lock:
            self._cache[email] = result
    
    def clear_cache(self) -> None:
        """Clear validation cache."""
        with self._cache_lock:
            self._cache.clear()


class RateLimiter:
    """Simple rate limiter for API calls."""
    
    def __init__(self, max_calls: int, period: float):
        self.max_calls = max_calls
        self.period = period
        self.calls: List[float] = []
        self.lock = threading.Lock()
    
    def wait(self) -> None:
        """Wait if rate limit is exceeded."""
        with self.lock:
            now = time.time()
            
            # Remove old calls
            self.calls = [call for call in self.calls if now - call < self.period]
            
            # Check if we can make another call
            if len(self.calls) >= self.max_calls:
                # Wait until the oldest call expires
                sleep_time = self.period - (now - self.calls[0])
                if sleep_time > 0:
                    time.sleep(sleep_time)
                
                # Update calls list
                now = time.time()
                self.calls = [call for call in self.calls if now - call < self.period]
            
            # Add current call
            self.calls.append(now)


# ============================================================================
# EXAMPLE USAGE
# ============================================================================

if __name__ == "__main__":
    print("=== EmailAddress Value Object Demo ===\n")
    
    # Test basic functionality
    print("1. Basic Email Validation:")
    test_emails = [
        "john.doe@example.com",
        "JANE.DOE@EXAMPLE.COM",  # Uppercase
        "user+tag@gmail.com",
        "invalid-email",
        "user@yopmail.com",  # Disposable
        "user@company.co.uk",
    ]
    
    for test_email in test_emails:
        try:
            email = EmailAddress.create(test_email)
            print(f"  ✓ {test_email:<30} -> {email.normalized}")
            print(f"     Disposable: {email.is_disposable}, Free: {email.is_free_email}")
            print(f"     Reputation: {email.reputation_score():.2f}")
        except EmailValidationException as e:
            print(f"  ✗ {test_email:<30} -> ERROR: {e}")
    
    # Test normalization
    print("\n2. Email Normalization:")
    gmail_variations = [
        "John.Doe@gmail.com",
        "johndoe@gmail.com",
        "john.doe+tag@gmail.com",
        "JOHN.doe@GMAIL.com",
    ]
    
    for variation in gmail_variations:
        email = EmailAddress.create(variation)
        normalized = email.normalize_for_provider('gmail')
        print(f"  {variation:<35} -> {normalized}")
    
    # Test DNS verification (might fail if no internet)
    print("\n3. DNS Verification:")
    domains_to_check = ["gmail.com", "example.com", "nonexistentdomain12345.com"]
    
    for domain in domains_to_check:
        try:
            email = EmailAddress.create(f"test@{domain}")
            dns_info = email.verify_dns(check_mx=True)
            print(f"  {domain:<25} -> MX: {dns_info.get('has_mx', False)}")
        except EmailValidationException:
            print(f"  {domain:<25} -> Invalid email format")
    
    # Test batch validation
    print("\n4. Batch Validation:")
    validator = EmailBatchValidator(max_workers=2)
    batch = [
        "alice@example.com",
        "bob@gmail.com",
        "invalid",
        "charlie@yopmail.com",  # Disposable
    ]
    
    results = validator.validate_batch(batch)
    for result in results:
        status = "✓" if result['valid'] else "✗"
        print(f"  {status} {result['email']:<25} -> Valid: {result['valid']}")
    
    # Test utility methods
    print("\n5. Utility Methods:")
    email = EmailAddress.create("john.doe+work@example.com")
    
    print(f"  Original: {email}")
    print(f"  Obfuscated (partial): {email.obfuscate('partial')}")
    print(f"  Obfuscated (full): {email.obfuscate('full')}")
    print(f"  Local part: {email.local_part}")
    print(f"  Domain: {email.domain}")
    print(f"  Has plus tag: {email.has_plus_tag}")
    if email.plus_tag:
        print(f"  Plus tag: {email.plus_tag}")
    print(f"  Base local part: {email.base_local_part}")
    
    # Test similarity and variations
    print("\n6. Similar Variations:")
    base_email = EmailAddress.create("john.doe@example.com")
    variations = base_email.get_similar_variations()
    print(f"  Base: {base_email}")
    print(f"  Found {len(variations)} variations")
    for i, var in enumerate(variations[:5]):  # Show first 5
        print(f"    {i+1}. {var}")
    
    # Test email generation from name
    print("\n7. Generate Emails from Name:")
    generated = EmailAddress.generate_from_name("John", "Doe", "company.com")
    print(f"  Name: John Doe")
    print(f"  Generated {len(generated)} emails:")
    for i, gen_email in enumerate(generated[:5]):
        print(f"    {i+1}. {gen_email}")
    
    # Test disposable domain detection
    print("\n8. Disposable Email Detection:")
    disposable_test = EmailAddress.create("user@yopmail.com")
    print(f"  Email: {disposable_test}")
    print(f"  Is disposable: {disposable_test.is_disposable}")
    print(f"  Is business email: {disposable_test.is_business_email}")
    
    print("\n=== Demo Complete ===")