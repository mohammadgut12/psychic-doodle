"""
Registration Service with Advanced Error Handling
Complete implementation of user registration with comprehensive validation
"""

from __future__ import annotations
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
import re
import hashlib
import bcrypt
import secrets
import string
from enum import Enum, auto
import uuid
import logging

# Import our error handling system
from error_system import (
    DomainException,
    ValidationException,
    ErrorContext,
    ErrorDetail,
    ErrorSeverity,
    ErrorCategory,
    create_error_detail
)

# ============ Enums and Data Classes ============
class PasswordStrength(Enum):
    """Password strength levels"""
    VERY_WEAK = auto()
    WEAK = auto()
    MEDIUM = auto()
    STRONG = auto()
    VERY_STRONG = auto()
    
    def __str__(self) -> str:
        return self.name.replace('_', ' ').title()
    
    @property
    def score(self) -> int:
        """Get numerical score for strength"""
        return {
            PasswordStrength.VERY_WEAK: 0,
            PasswordStrength.WEAK: 25,
            PasswordStrength.MEDIUM: 50,
            PasswordStrength.STRONG: 75,
            PasswordStrength.VERY_STRONG: 100
        }[self]


class ValidationResult:
    """Result of password validation"""
    
    def __init__(
        self,
        is_valid: bool = True,
        errors: List[ErrorDetail] = None,
        warnings: List[str] = None,
        suggestions: List[str] = None,
        strength: PasswordStrength = PasswordStrength.MEDIUM,
        score: int = 0,
        entropy_bits: float = 0
    ):
        self.is_valid = is_valid
        self.errors = errors or []
        self.warnings = warnings or []
        self.suggestions = suggestions or []
        self.strength = strength
        self.score = score
        self.entropy_bits = entropy_bits
        
        # Calculate score if not provided
        if score == 0 and strength:
            self.score = strength.score
    
    def add_error(self, error: ErrorDetail) -> None:
        """Add error to result"""
        self.errors.append(error)
        self.is_valid = False
    
    def add_warning(self, warning: str) -> None:
        """Add warning to result"""
        self.warnings.append(warning)
    
    def add_suggestion(self, suggestion: str) -> None:
        """Add suggestion to result"""
        self.suggestions.append(suggestion)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return {
            "is_valid": self.is_valid,
            "strength": str(self.strength),
            "score": self.score,
            "entropy_bits": self.entropy_bits,
            "errors": [error.to_dict() for error in self.errors],
            "warnings": self.warnings,
            "suggestions": self.suggestions
        }


@dataclass
class ValidationConfig:
    """Configuration for validation"""
    min_password_length: int = 12
    max_password_length: int = 128
    require_special_chars: bool = True
    require_numbers: bool = True
    require_uppercase: bool = True
    require_lowercase: bool = True
    max_consecutive_chars: int = 3
    max_sequential_chars: int = 3
    min_unique_chars: int = 8
    check_common_passwords: bool = True
    check_breached_passwords: bool = True
    check_similar_to_user_info: bool = True
    check_keyboard_patterns: bool = True
    check_repeating_patterns: bool = True
    
    # Strength thresholds
    weak_threshold: int = 30
    medium_threshold: int = 50
    strong_threshold: int = 75
    very_strong_threshold: int = 90
    
    # Policy settings
    max_password_age_days: int = 90
    password_history_size: int = 5
    max_failed_attempts: int = 5
    lockout_duration_minutes: int = 15
    
    def validate_config(self) -> None:
        """Validate configuration values"""
        errors = []
        
        if self.min_password_length < 1:
            errors.append("min_password_length must be positive")
        if self.max_password_length < self.min_password_length:
            errors.append("max_password_length must be >= min_password_length")
        if self.min_unique_chars > self.max_password_length:
            errors.append("min_unique_chars cannot exceed max_password_length")
        
        if errors:
            raise ValueError(f"Invalid config: {', '.join(errors)}")


@dataclass
class PasswordValidationContext:
    """Context for password validation"""
    field_name: str = "password"
    username: Optional[str] = None
    email: Optional[str] = None
    user_id: Optional[str] = None
    min_strength: PasswordStrength = PasswordStrength.MEDIUM
    existing_password_hash: Optional[str] = None
    user_data: Dict[str, Any] = field(default_factory=dict)
    operation: str = "validate_password"
    metadata: Dict[str, Any] = field(default_factory=dict)


# ============ Validation Strategies ============
class PasswordValidationStrategy:
    """Base class for password validation strategies"""
    
    def __init__(self, config: ValidationConfig):
        self.config = config
    
    def validate(self, password: str, context: PasswordValidationContext) -> ValidationResult:
        """Validate password"""
        raise NotImplementedError


class AdvancedPasswordValidationStrategy(PasswordValidationStrategy):
    """Advanced password validation with multiple checks"""
    
    # Common passwords to avoid (top 1000 most common)
    COMMON_PASSWORDS = {
        "password", "123456", "12345678", "123456789", "1234567890",
        "qwerty", "password1", "1234567", "123123", "111111",
        "admin", "letmein", "welcome", "monkey", "sunshine",
        "iloveyou", "trustno1", "123456789", "password123",
        "football", "baseball", "superman", "dragon", "master"
    }
    
    # Keyboard patterns
    KEYBOARD_PATTERNS = [
        r"qwerty", r"asdfgh", r"zxcvbn", r"123456", r"987654",
        r"qazwsx", r"edcrfv", r"rfvtgb", r"tgbnhy", r"yhnujm"
    ]
    
    def __init__(self, config: ValidationConfig):
        super().__init__(config)
        self.breached_passwords_cache = set()  # In production, use external service
    
    def validate(self, password: str, context: PasswordValidationContext) -> ValidationResult:
        """Comprehensive password validation"""
        result = ValidationResult()
        
        # Basic length check
        self._check_length(password, context, result)
        
        # Character requirements
        self._check_character_requirements(password, context, result)
        
        # Pattern checks
        self._check_patterns(password, context, result)
        
        # Security checks
        self._check_security(password, context, result)
        
        # Calculate strength
        if result.is_valid:
            self._calculate_strength(password, context, result)
            
            # Check against minimum required strength
            if result.strength.score < context.min_strength.score:
                result.add_error(create_error_detail(
                    field=context.field_name,
                    message=f"Password strength insufficient. Required: {context.min_strength}, Actual: {result.strength}",
                    code="PASSWORD_STRENGTH_INSUFFICIENT",
                    suggestion=f"Use a stronger password. Score: {result.score}/{context.min_strength.score}"
                ))
        
        # Add suggestions for improvement
        if result.score < 75:
            self._add_improvement_suggestions(password, result)
        
        return result
    
    def _check_length(self, password: str, context: PasswordValidationContext, result: ValidationResult) -> None:
        """Check password length"""
        if len(password) < self.config.min_password_length:
            result.add_error(create_error_detail(
                field=context.field_name,
                message=f"Password too short. Minimum {self.config.min_password_length} characters required",
                value=len(password),
                constraint=self.config.min_password_length,
                code="PASSWORD_TOO_SHORT"
            ))
        
        if len(password) > self.config.max_password_length:
            result.add_error(create_error_detail(
                field=context.field_name,
                message=f"Password too long. Maximum {self.config.max_password_length} characters allowed",
                value=len(password),
                constraint=self.config.max_password_length,
                code="PASSWORD_TOO_LONG"
            ))
    
    def _check_character_requirements(self, password: str, context: PasswordValidationContext, result: ValidationResult) -> None:
        """Check character requirements"""
        
        # Check for required character types
        if self.config.require_uppercase and not re.search(r'[A-Z]', password):
            result.add_error(create_error_detail(
                field=context.field_name,
                message="Password must contain at least one uppercase letter",
                code="MISSING_UPPERCASE"
            ))
        
        if self.config.require_lowercase and not re.search(r'[a-z]', password):
            result.add_error(create_error_detail(
                field=context.field_name,
                message="Password must contain at least one lowercase letter",
                code="MISSING_LOWERCASE"
            ))
        
        if self.config.require_numbers and not re.search(r'\d', password):
            result.add_error(create_error_detail(
                field=context.field_name,
                message="Password must contain at least one number",
                code="MISSING_NUMBER"
            ))
        
        if self.config.require_special_chars and not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            result.add_error(create_error_detail(
                field=context.field_name,
                message="Password must contain at least one special character",
                code="MISSING_SPECIAL_CHAR"
            ))
    
    def _check_patterns(self, password: str, context: PasswordValidationContext, result: ValidationResult) -> None:
        """Check for problematic patterns"""
        
        # Check consecutive characters
        if self._has_consecutive_chars(password, self.config.max_consecutive_chars):
            result.add_error(create_error_detail(
                field=context.field_name,
                message=f"Password contains more than {self.config.max_consecutive_chars} consecutive identical characters",
                code="CONSECUTIVE_CHARS"
            ))
        
        # Check sequential characters (like abc, 123)
        if self._has_sequential_chars(password, self.config.max_sequential_chars):
            result.add_error(create_error_detail(
                field=context.field_name,
                message=f"Password contains sequential characters (like 'abc' or '123')",
                code="SEQUENTIAL_CHARS"
            ))
        
        # Check unique characters
        unique_chars = len(set(password))
        if unique_chars < self.config.min_unique_chars:
            result.add_error(create_error_detail(
                field=context.field_name,
                message=f"Password must contain at least {self.config.min_unique_chars} unique characters",
                value=unique_chars,
                constraint=self.config.min_unique_chars,
                code="INSUFFICIENT_UNIQUE_CHARS"
            ))
    
    def _check_security(self, password: str, context: PasswordValidationContext, result: ValidationResult) -> None:
        """Check security-related issues"""
        
        # Check against common passwords
        if self.config.check_common_passwords and password.lower() in self.COMMON_PASSWORDS:
            result.add_error(create_error_detail(
                field=context.field_name,
                message="Password is too common and easily guessable",
                code="COMMON_PASSWORD"
            ))
        
        # Check against breached passwords (simplified)
        if self.config.check_breached_passwords and self._is_breached_password(password):
            result.add_error(create_error_detail(
                field=context.field_name,
                message="Password has been found in data breaches. Choose a different password.",
                code="BREACHED_PASSWORD",
                severity="HIGH"
            ))
        
        # Check similarity to user information
        if self.config.check_similar_to_user_info:
            self._check_user_info_similarity(password, context, result)
        
        # Check keyboard patterns
        if self.config.check_keyboard_patterns:
            for pattern in self.KEYBOARD_PATTERNS:
                if pattern in password.lower():
                    result.add_error(create_error_detail(
                        field=context.field_name,
                        message="Password contains common keyboard pattern",
                        code="KEYBOARD_PATTERN"
                    ))
                    break
    
    def _check_user_info_similarity(self, password: str, context: PasswordValidationContext, result: ValidationResult) -> None:
        """Check if password is too similar to user information"""
        user_info = []
        
        if context.username:
            user_info.append(context.username.lower())
        if context.email:
            # Extract username part from email
            email_user = context.email.split('@')[0].lower()
            user_info.append(email_user)
        
        for info in user_info:
            if info and (info in password.lower() or password.lower() in info):
                result.add_error(create_error_detail(
                    field=context.field_name,
                    message="Password is too similar to your username or email",
                    code="SIMILAR_TO_USER_INFO"
                ))
                break
    
    def _calculate_strength(self, password: str, context: PasswordValidationContext, result: ValidationResult) -> None:
        """Calculate password strength score"""
        score = 0
        
        # Length score (up to 30 points)
        length = len(password)
        if length >= 20:
            score += 30
        elif length >= 16:
            score += 25
        elif length >= 12:
            score += 20
        elif length >= 8:
            score += 10
        
        # Character variety score (up to 40 points)
        char_types = 0
        if re.search(r'[A-Z]', password):
            char_types += 1
        if re.search(r'[a-z]', password):
            char_types += 1
        if re.search(r'\d', password):
            char_types += 1
        if re.search(r'[^A-Za-z0-9]', password):
            char_types += 1
        
        score += char_types * 10  # 10 points per character type
        
        # Entropy score (up to 30 points)
        entropy = self._calculate_entropy(password)
        result.entropy_bits = entropy
        
        if entropy >= 80:
            score += 30
        elif entropy >= 60:
            score += 20
        elif entropy >= 40:
            score += 10
        
        # Penalties for patterns
        if self._has_consecutive_chars(password, 2):
            score -= 10
        if self._has_sequential_chars(password, 2):
            score -= 10
        
        # Ensure score is within bounds
        score = max(0, min(100, score))
        result.score = score
        
        # Determine strength level
        if score >= self.config.very_strong_threshold:
            result.strength = PasswordStrength.VERY_STRONG
        elif score >= self.config.strong_threshold:
            result.strength = PasswordStrength.STRONG
        elif score >= self.config.medium_threshold:
            result.strength = PasswordStrength.MEDIUM
        elif score >= self.config.weak_threshold:
            result.strength = PasswordStrength.WEAK
        else:
            result.strength = PasswordStrength.VERY_WEAK
    
    def _add_improvement_suggestions(self, password: str, result: ValidationResult) -> None:
        """Add suggestions for password improvement"""
        suggestions = []
        
        if len(password) < 12:
            suggestions.append(f"Increase password length to at least 12 characters (currently {len(password)})")
        
        if not re.search(r'[A-Z]', password):
            suggestions.append("Add uppercase letters")
        
        if not re.search(r'[a-z]', password):
            suggestions.append("Add lowercase letters")
        
        if not re.search(r'\d', password):
            suggestions.append("Add numbers")
        
        if not re.search(r'[^A-Za-z0-9]', password):
            suggestions.append("Add special characters (!@#$%^&* etc.)")
        
        if self._has_consecutive_chars(password, 2):
            suggestions.append("Avoid repeating characters")
        
        if self._has_sequential_chars(password, 2):
            suggestions.append("Avoid sequential characters (abc, 123)")
        
        result.suggestions = suggestions
    
    def get_detailed_report(self, password: str, context: PasswordValidationContext) -> Dict[str, Any]:
        """Get detailed password analysis report"""
        result = self.validate(password, context)
        
        # Additional analysis
        char_distribution = self._analyze_char_distribution(password)
        common_patterns = self._detect_common_patterns(password)
        
        return {
            "validation_result": result.to_dict(),
            "length_analysis": {
                "length": len(password),
                "recommended_min": self.config.min_password_length,
                "status": "adequate" if len(password) >= self.config.min_password_length else "insufficient"
            },
            "character_analysis": {
                "uppercase_count": len(re.findall(r'[A-Z]', password)),
                "lowercase_count": len(re.findall(r'[a-z]', password)),
                "digit_count": len(re.findall(r'\d', password)),
                "special_count": len(re.findall(r'[^A-Za-z0-9]', password)),
                "unique_chars": len(set(password)),
                "distribution": char_distribution
            },
            "strength_analysis": {
                "level": str(result.strength),
                "score": result.score,
                "entropy_bits": result.entropy_bits,
                "crack_time_estimate": self._estimate_crack_time(result.entropy_bits)
            },
            "security_analysis": {
                "is_common": password.lower() in self.COMMON_PASSWORDS,
                "has_patterns": len(common_patterns) > 0,
                "detected_patterns": common_patterns,
                "similar_to_user_info": self._check_similarity_to_user_info(password, context)
            },
            "recommendations": result.suggestions
        }
    
    # ============ Helper Methods ============
    
    def _has_consecutive_chars(self, text: str, max_allowed: int) -> bool:
        """Check for consecutive identical characters"""
        if not text:
            return False
        
        count = 1
        for i in range(1, len(text)):
            if text[i] == text[i-1]:
                count += 1
                if count > max_allowed:
                    return True
            else:
                count = 1
        
        return False
    
    def _has_sequential_chars(self, text: str, length: int) -> bool:
        """Check for sequential characters"""
        text_lower = text.lower()
        
        for i in range(len(text_lower) - length + 1):
            substring = text_lower[i:i+length]
            
            # Check ascending sequence
            if all(ord(substring[j]) == ord(substring[0]) + j for j in range(length)):
                return True
            
            # Check descending sequence
            if all(ord(substring[j]) == ord(substring[0]) - j for j in range(length)):
                return True
        
        return False
    
    def _is_breached_password(self, password: str) -> bool:
        """Check if password is in breached passwords list (simplified)"""
        # In production, use HaveIBeenPwned API or similar
        return False
    
    def _calculate_entropy(self, password: str) -> float:
        """Calculate password entropy in bits"""
        if not password:
            return 0.0
        
        # Count character classes
        char_classes = 0
        if re.search(r'[a-z]', password):
            char_classes += 26
        if re.search(r'[A-Z]', password):
            char_classes += 26
        if re.search(r'\d', password):
            char_classes += 10
        if re.search(r'[^A-Za-z0-9]', password):
            # Estimate 32 common special characters
            char_classes += 32
        
        if char_classes == 0:
            return 0.0
        
        # Calculate entropy: log2(char_classes^length)
        return len(password) * (char_classes.bit_length() - 1)
    
    def _analyze_char_distribution(self, password: str) -> Dict[str, int]:
        """Analyze character distribution"""
        distribution = {
            "uppercase": 0,
            "lowercase": 0,
            "digits": 0,
            "special": 0
        }
        
        for char in password:
            if char.isupper():
                distribution["uppercase"] += 1
            elif char.islower():
                distribution["lowercase"] += 1
            elif char.isdigit():
                distribution["digits"] += 1
            else:
                distribution["special"] += 1
        
        return distribution
    
    def _detect_common_patterns(self, password: str) -> List[str]:
        """Detect common patterns in password"""
        patterns = []
        
        # Check for dates (YYYY, YY, MM/DD, etc.)
        date_patterns = [
            r'\d{4}',  # Year
            r'\d{2}/\d{2}',  # MM/DD
            r'\d{2}-\d{2}',  # MM-DD
            r'\d{8}',  # YYYYMMDD
        ]
        
        for pattern in date_patterns:
            if re.search(pattern, password):
                patterns.append("date_pattern")
                break
        
        # Check for common words
        common_words = ["password", "admin", "welcome", "login", "secret"]
        for word in common_words:
            if word in password.lower():
                patterns.append("common_word")
                break
        
        return patterns
    
    def _estimate_crack_time(self, entropy_bits: float) -> str:
        """Estimate time to crack password"""
        if entropy_bits < 40:
            return "instantly"
        elif entropy_bits < 60:
            return "minutes to hours"
        elif entropy_bits < 80:
            return "days to weeks"
        elif entropy_bits < 100:
            return "months to years"
        else:
            return "centuries"
    
    def _check_similarity_to_user_info(self, password: str, context: PasswordValidationContext) -> bool:
        """Check similarity to user information"""
        user_strings = []
        
        if context.username:
            user_strings.append(context.username.lower())
        if context.email:
            user_strings.append(context.email.split('@')[0].lower())
        
        for user_str in user_strings:
            if user_str and (user_str in password.lower() or password.lower() in user_str):
                return True
        
        return False


# ============ Password Policy Manager ============
class PasswordPolicyManager:
    """Manager for password policies and history"""
    
    def __init__(self, config: ValidationConfig):
        self.config = config
        self.password_history = {}  # user_id -> List[hashed_passwords]
        self.failed_attempts = {}   # user_id -> (count, lockout_until)
        self.logger = logging.getLogger(__name__)
    
    def validate_with_policy(
        self, 
        password: str, 
        user_id: str,
        context: PasswordValidationContext
    ) -> Tuple[bool, List[str]]:
        """Validate password against policies"""
        errors = []
        
        # Check if user is locked out
        if self._is_user_locked_out(user_id):
            errors.append("Account is temporarily locked due to too many failed attempts")
            return False, errors
        
        # Check password history
        if not self._is_password_new(password, user_id):
            errors.append("Password cannot be the same as previous passwords")
        
        # Check password age if existing password provided
        if context.existing_password_hash:
            # In production, you'd check when the password was last changed
            pass
        
        return len(errors) == 0, errors
    
    def record_failed_attempt(self, user_id: str) -> None:
        """Record a failed password attempt"""
        current_time = datetime.now(timezone.utc)
        
        if user_id not in self.failed_attempts:
            self.failed_attempts[user_id] = (1, None)
        else:
            count, lockout_until = self.failed_attempts[user_id]
            
            # Check if lockout period has expired
            if lockout_until and current_time > lockout_until:
                # Reset count after lockout expires
                self.failed_attempts[user_id] = (1, None)
            else:
                count += 1
                
                # Check if we should lock the account
                if count >= self.config.max_failed_attempts:
                    lockout_until = current_time + timedelta(
                        minutes=self.config.lockout_duration_minutes
                    )
                    self.logger.warning(f"User {user_id} locked out until {lockout_until}")
                
                self.failed_attempts[user_id] = (count, lockout_until)
    
    def record_successful_attempt(self, user_id: str) -> None:
        """Record successful attempt and reset failed attempts"""
        if user_id in self.failed_attempts:
            del self.failed_attempts[user_id]
    
    def add_to_history(self, password: str, user_id: str) -> None:
        """Add password to history"""
        password_hash = self._hash_password(password)
        
        if user_id not in self.password_history:
            self.password_history[user_id] = []
        
        # Add to beginning of list
        self.password_history[user_id].insert(0, password_hash)
        
        # Keep only recent history
        if len(self.password_history[user_id]) > self.config.password_history_size:
            self.password_history[user_id] = self.password_history[user_id][:self.config.password_history_size]
    
    def _is_user_locked_out(self, user_id: str) -> bool:
        """Check if user is locked out"""
        if user_id not in self.failed_attempts:
            return False
        
        count, lockout_until = self.failed_attempts[user_id]
        
        if lockout_until:
            current_time = datetime.now(timezone.utc)
            if current_time < lockout_until:
                return True
            else:
                # Lockout period has expired
                del self.failed_attempts[user_id]
                return False
        
        return False
    
    def _is_password_new(self, password: str, user_id: str) -> bool:
        """Check if password is not in history"""
        if user_id not in self.password_history:
            return True
        
        new_hash = self._hash_password(password)
        
        # Check against all historical hashes
        for old_hash in self.password_history[user_id]:
            if new_hash == old_hash:
                return False
        
        return True
    
    def _hash_password(self, password: str) -> str:
        """Hash password for storage in history"""
        # Use a simple hash for history checking
        # In production, use proper password hashing like bcrypt
        return hashlib.sha256(password.encode()).hexdigest()


# ============ Custom Exceptions ============
class PasswordValidationException(DomainException):
    """Exception for password validation failures"""
    
    def __init__(
        self,
        message: str,
        errors: List[ErrorDetail],
        context: Optional[ErrorContext] = None,
        severity: ErrorSeverity = ErrorSeverity.MEDIUM
    ):
        super().__init__(
            message=message,
            details=errors,
            context=context or ErrorContext.from_current_frame("password_validation"),
            severity=severity,
            category=ErrorCategory.VALIDATION,
            code="PASSWORD_VALIDATION_001",
            is_retryable=False,
            suggested_action="Please review password requirements and try again",
            documentation_url="/docs/errors/password-validation"
        )


class UserRegistrationException(DomainException):
    """Exception for user registration failures"""
    
    def __init__(
        self,
        message: str,
        field_errors: Dict[str, str],
        context: Optional[ErrorContext] = None,
        severity: ErrorSeverity = ErrorSeverity.MEDIUM
    ):
        # Convert field errors to ErrorDetails
        errors = []
        for field, error_msg in field_errors.items():
            errors.append(create_error_detail(
                field=field,
                message=error_msg,
                code="REGISTRATION_ERROR"
            ))
        
        super().__init__(
            message=message,
            details=errors,
            context=context,
            severity=severity,
            category=ErrorCategory.VALIDATION,
            code="REGISTRATION_001",
            is_retryable=False,
            suggested_action="Please fix the registration errors and try again",
            documentation_url="/docs/errors/registration"
        )


# ============ Registration Service ============
class RegistrationService:
    """Complete user registration service with error handling"""
    
    def __init__(self, config: Optional[ValidationConfig] = None):
        self.config = config or ValidationConfig()
        self.config.validate_config()
        
        # Initialize components
        self.password_validator = AdvancedPasswordValidationStrategy(self.config)
        self.policy_manager = PasswordPolicyManager(self.config)
        
        # User repository (simulated)
        self.users = {}
        
        # Logger
        self.logger = logging.getLogger(__name__)
    
    def register_user(
        self, 
        username: str, 
        email: str, 
        password: str,
        additional_data: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Register a new user with comprehensive validation
        
        Args:
            username: Desired username
            email: User email
            password: Desired password
            additional_data: Additional user data
            
        Returns:
            Registration result with details
            
        Raises:
            UserRegistrationException: If registration fails
            PasswordValidationException: If password validation fails
        """
        # Start timing
        start_time = datetime.now(timezone.utc)
        
        # Create error context
        context = ErrorContext.from_current_frame(
            operation="register_user",
            user_id=username,
            metadata={
                "email": email,
                "registration_time": start_time.isoformat()
            }
        )
        
        try:
            # Step 1: Validate inputs
            input_errors = self._validate_inputs(username, email, password, additional_data)
            if input_errors:
                raise UserRegistrationException(
                    message="Registration validation failed",
                    field_errors=input_errors,
                    context=context
                )
            
            # Step 2: Check if user already exists
            if self._user_exists(username, email):
                raise UserRegistrationException(
                    message="User already exists",
                    field_errors={
                        "username": "Username already taken",
                        "email": "Email already registered"
                    },
                    context=context
                )
            
            # Step 3: Create password validation context
            password_context = PasswordValidationContext(
                field_name="password",
                username=username,
                email=email,
                user_id=username,
                min_strength=PasswordStrength.STRONG,
                metadata={"registration": True}
            )
            
            # Step 4: Validate password
            password_result = self.password_validator.validate(password, password_context)
            
            if not password_result.is_valid:
                # Convert validation result to PasswordValidationException
                raise PasswordValidationException(
                    message="Password validation failed",
                    errors=password_result.errors,
                    context=context
                )
            
            # Step 5: Check password against policies
            policy_valid, policy_errors = self.policy_manager.validate_with_policy(
                password, 
                username,
                password_context
            )
            
            if not policy_valid:
                raise UserRegistrationException(
                    message="Password policy violation",
                    field_errors={"password": ", ".join(policy_errors)},
                    context=context
                )
            
            # Step 6: Generate user ID and hash password
            user_id = str(uuid.uuid4())
            password_hash = self._hash_password(password)
            
            # Step 7: Create user object
            user = {
                "user_id": user_id,
                "username": username,
                "email": email,
                "password_hash": password_hash,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "last_login": None,
                "is_active": True,
                "metadata": additional_data or {},
                "password_strength": password_result.strength.value,
                "password_score": password_result.score
            }
            
            # Step 8: Store user (simulated)
            self.users[username] = user
            self.users[email] = user  # Also index by email
            
            # Step 9: Add password to history
            self.policy_manager.add_to_history(password, username)
            
            # Step 10: Get detailed report
            report = self.password_validator.get_detailed_report(password, password_context)
            
            # Calculate duration
            duration = (datetime.now(timezone.utc) - start_time).total_seconds()
            
            # Log successful registration
            self.logger.info(
                f"User registered successfully: {username}",
                extra={
                    "user_id": user_id,
                    "username": username,
                    "email": email,
                    "duration_seconds": duration,
                    "password_strength": str(password_result.strength),
                    "password_score": password_result.score
                }
            )
            
            return {
                'success': True,
                'user_id': user_id,
                'username': username,
                'email': email,
                'strength': report['strength_analysis']['level'],
                'score': report['strength_analysis']['score'],
                'entropy_bits': report['strength_analysis']['entropy_bits'],
                'crack_time_estimate': report['strength_analysis']['crack_time_estimate'],
                'recommendations': report['recommendations'],
                'created_at': user['created_at'],
                'warnings': password_result.warnings,
                'registration_time_ms': duration * 1000
            }
            
        except (UserRegistrationException, PasswordValidationException) as e:
            # These are expected business errors
            e.context = context.with_metadata(
                duration_ms=(datetime.now(timezone.utc) - start_time).total_seconds() * 1000
            )
            e.log(self.logger)
            raise
            
        except Exception as e:
            # Unexpected error
            error_context = context.with_metadata(
                error_type="unexpected_registration_error",
                duration_ms=(datetime.now(timezone.utc) - start_time).total_seconds() * 1000
            )
            
            unexpected_error = DomainException(
                message=f"Unexpected error during registration: {str(e)}",
                context=error_context,
                severity=ErrorSeverity.HIGH,
                category=ErrorCategory.SYSTEM,
                cause=e
            )
            
            unexpected_error.log(self.logger)
            raise unexpected_error
    
    def validate_password_only(
        self,
        password: str,
        username: Optional[str] = None,
        email: Optional[str] = None
    ) -> Dict[str, Any]:
        """Validate password only (for password change or strength checking)"""
        context = PasswordValidationContext(
            field_name="password",
            username=username,
            email=email,
            min_strength=PasswordStrength.STRONG
        )
        
        result = self.password_validator.validate(password, context)
        report = self.password_validator.get_detailed_report(password, context)
        
        return {
            "is_valid": result.is_valid,
            "strength": report['strength_analysis']['level'],
            "score": report['strength_analysis']['score'],
            "analysis": report
        }
    
    def generate_strong_password(
        self,
        length: int = 16,
        include_special: bool = True,
        include_numbers: bool = True,
        include_uppercase: bool = True
    ) -> str:
        """Generate a strong random password"""
        characters = string.ascii_lowercase
        
        if include_uppercase:
            characters += string.ascii_uppercase
        if include_numbers:
            characters += string.digits
        if include_special:
            characters += string.punctuation
        
        # Ensure we have at least one of each required type
        password_chars = []
        
        if include_uppercase:
            password_chars.append(secrets.choice(string.ascii_uppercase))
        if include_numbers:
            password_chars.append(secrets.choice(string.digits))
        if include_special:
            password_chars.append(secrets.choice(string.punctuation))
        
        # Fill the rest with random characters
        remaining_length = length - len(password_chars)
        if remaining_length > 0:
            password_chars.extend(secrets.choice(characters) for _ in range(remaining_length))
        
        # Shuffle to avoid predictable patterns
        secrets.SystemRandom().shuffle(password_chars)
        
        password = ''.join(password_chars)
        
        # Validate the generated password
        context = PasswordValidationContext(
            field_name="generated_password",
            min_strength=PasswordStrength.VERY_STRONG
        )
        
        result = self.password_validator.validate(password, context)
        
        if not result.is_valid:
            # Regenerate if not valid (should be rare)
            return self.generate_strong_password(length, include_special, include_numbers, include_uppercase)
        
        return password
    
    # ============ Helper Methods ============
    
    def _validate_inputs(
        self,
        username: str,
        email: str,
        password: str,
        additional_data: Optional[Dict[str, Any]]
    ) -> Dict[str, str]:
        """Validate basic input data"""
        errors = {}
        
        # Validate username
        if not username or len(username.strip()) < 3:
            errors["username"] = "Username must be at least 3 characters"
        elif not re.match(r'^[a-zA-Z0-9_.-]+$', username):
            errors["username"] = "Username can only contain letters, numbers, dots, dashes, and underscores"
        elif len(username) > 50:
            errors["username"] = "Username cannot exceed 50 characters"
        
        # Validate email
        if not email:
            errors["email"] = "Email is required"
        elif not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
            errors["email"] = "Invalid email format"
        elif len(email) > 255:
            errors["email"] = "Email cannot exceed 255 characters"
        
        # Validate password
        if not password:
            errors["password"] = "Password is required"
        elif len(password) < self.config.min_password_length:
            errors["password"] = f"Password must be at least {self.config.min_password_length} characters"
        
        # Validate additional data if provided
        if additional_data:
            if not isinstance(additional_data, dict):
                errors["additional_data"] = "Additional data must be a dictionary"
            else:
                # Check for maximum size
                try:
                    json_size = len(json.dumps(additional_data))
                    if json_size > 1024 * 10:  # 10KB max
                        errors["additional_data"] = "Additional data too large"
                except:
                    errors["additional_data"] = "Invalid additional data format"
        
        return errors
    
    def _user_exists(self, username: str, email: str) -> bool:
        """Check if user already exists"""
        return username in self.users or email in self.users
    
    def _hash_password(self, password: str) -> str:
        """Hash password for storage"""
        # In production, use bcrypt or Argon2
        # This is a simplified version for demonstration
        salt = bcrypt.gensalt()
        return bcrypt.hashpw(password.encode(), salt).decode()


# ============ Example Usage ============
if __name__ == "__main__":
    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler('registration_service.log', encoding='utf-8')
        ]
    )
    
    print("=" * 80)
    print("Registration Service with Advanced Error Handling")
    print("=" * 80)
    
    # Create service
    service = RegistrationService()
    
    # Test cases
    test_cases = [
        {
            "name": "Valid Registration",
            "username": "john_doe123",
            "email": "john.doe@example.com",
            "password": "Str0ngP@ssw0rd!2024"
        },
        {
            "name": "Weak Password",
            "username": "jane_doe",
            "email": "jane.doe@example.com",
            "password": "123456"
        },
        {
            "name": "Password Similar to Username",
            "username": "testuser",
            "email": "test@example.com",
            "password": "Testuser123!"
        },
        {
            "name": "Invalid Email",
            "username": "bob_smith",
            "email": "invalid-email",
            "password": "Str0ngP@ssw0rd!"
        }
    ]
    
    for test in test_cases:
        print(f"\n{'='*60}")
        print(f"Test: {test['name']}")
        print(f"{'='*60}")
        
        try:
            result = service.register_user(
                username=test['username'],
                email=test['email'],
                password=test['password'],
                additional_data={"source": "test_suite"}
            )
            
            print(f"✓ SUCCESS")
            print(f"  User ID: {result['user_id']}")
            print(f"  Strength: {result['strength']} (Score: {result['score']})")
            print(f"  Entropy: {result['entropy_bits']:.1f} bits")
            print(f"  Crack Time: {result['crack_time_estimate']}")
            
        except UserRegistrationException as e:
            print(f"✗ REGISTRATION ERROR: {e.message}")
            for detail in e.details:
                print(f"  - {detail.field}: {detail.message}")
                
        except PasswordValidationException as e:
            print(f"✗ PASSWORD ERROR: {e.message}")
            for detail in e.details:
                print(f"  - {detail.message}")
                
        except Exception as e:
            print(f"✗ UNEXPECTED ERROR: {type(e).__name__}: {str(e)}")
    
    # Test password generator
    print(f"\n{'='*60}")
    print("Password Generator Test")
    print(f"{'='*60}")
    
    generated_password = service.generate_strong_password(length=20)
    print(f"Generated Password: {generated_password}")
    
    validation_result = service.validate_password_only(generated_password)
    print(f"Strength: {validation_result['strength']} (Score: {validation_result['score']})")
    
    print(f"\n{'='*80}")
    print("All tests completed!")
    print("=" * 80)