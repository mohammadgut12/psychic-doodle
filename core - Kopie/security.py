from datetime import datetime, timedelta
from typing import Any, Dict, Optional, Union, Tuple, List
from uuid import uuid4
import secrets
import hashlib
import hmac
import base64
from jose import jwt, JWTError, ExpiredSignatureError
from jose.constants import ALGORITHMS
from passlib.context import CryptContext
from passlib.exc import UnknownHashError
import bcrypt
import argon2
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from cryptography.hazmat.primitives.twofactor import InvalidToken
from cryptography.hazmat.backends import default_backend
import pyotp
import qrcode
from io import BytesIO
import re

from core.config import settings
from core.exceptions import (
    TokenError,
    ExpiredTokenError,
    InvalidTokenError,
    SecurityError,
    AuthenticationError
)


class SecurityManager:
    """
    مدیر امنیتی جامع برای:
    - مدیریت رمز عبور
    - JWT Token
    - Encryption/Decryption
    - 2FA
    - CSRF Protection
    - Rate Limiting
    - Security Headers
    """
    
    def __init__(self):
        # Password hashing contexts
        self.bcrypt_context = CryptContext(
            schemes=["bcrypt"],
            deprecated="auto",
            bcrypt__rounds=12  # افزایش امنیت
        )
        
        self.argon2_context = CryptContext(
            schemes=["argon2"],
            deprecated="auto",
            argon2__time_cost=3,
            argon2__memory_cost=65536,
            argon2__parallelism=4,
            argon2__salt_len=16,
            argon2__hash_len=32
        )
        
        # Encryption key (در production باید از تنظیمات بیاید)
        self.encryption_key = self._derive_encryption_key(settings.SECRET_KEY.get_secret_value())
        self.cipher_suite = Fernet(self.encryption_key)
        
        # TOTP برای 2FA
        self.totp = pyotp.TOTP(
            settings.SECRET_KEY.get_secret_value(),
            interval=300,  # 5 minutes
            digits=6
        )
    
    # ==================== Password Security ====================
    
    def get_password_hash(self, password: str, algorithm: str = "bcrypt") -> str:
        """
        هش کردن رمز عبور با الگوریتم انتخابی
        
        Args:
            password: رمز عبور plain text
            algorithm: bcrypt یا argon2
            
        Returns:
            رمز عبور هش شده
        """
        self._validate_password_strength(password)
        
        if algorithm == "argon2":
            return self.argon2_context.hash(password)
        else:  # default to bcrypt
            return self.bcrypt_context.hash(password)
    
    def verify_password(
        self, 
        plain_password: str, 
        hashed_password: str
    ) -> Tuple[bool, Optional[str]]:
        """
        بررسی رمز عبور با تشخیص خودکار الگوریتم
        
        Returns:
            Tuple[is_valid, algorithm]
        """
        try:
            # تشخیص الگوریتم و بررسی
            if hashed_password.startswith("$argon2"):
                is_valid = self.argon2_context.verify(plain_password, hashed_password)
                algorithm = "argon2"
            elif hashed_password.startswith("$2b$") or hashed_password.startswith("$2a$"):
                is_valid = self.bcrypt_context.verify(plain_password, hashed_password)
                algorithm = "bcrypt"
            else:
                # fallback برای backward compatibility
                is_valid = self.bcrypt_context.verify(plain_password, hashed_password)
                algorithm = "bcrypt"
            
            # بررسی نیاز به rehash
            if is_valid and self._needs_rehash(hashed_password):
                return True, f"{algorithm}_needs_rehash"
            
            return is_valid, algorithm
            
        except UnknownHashError:
            raise SecurityError("فرمت رمز عبور هش شده نامعتبر است")
    
    def _validate_password_strength(self, password: str) -> None:
        """
        اعتبارسنجی قدرت رمز عبور
        """
        if len(password) < settings.PASSWORD_MIN_LENGTH:
            raise SecurityError(
                f"رمز عبور باید حداقل {settings.PASSWORD_MIN_LENGTH} کاراکتر باشد"
            )
        
        if len(password) > settings.PASSWORD_MAX_LENGTH:
            raise SecurityError(
                f"رمز عبور نمی‌تواند بیش از {settings.PASSWORD_MAX_LENGTH} کاراکتر باشد"
            )
        
        # بررسی حروف بزرگ
        if not re.search(r'[A-Z]', password):
            raise SecurityError("رمز عبور باید حداقل یک حرف بزرگ انگلیسی داشته باشد")
        
        # بررسی حروف کوچک
        if not re.search(r'[a-z]', password):
            raise SecurityError("رمز عبور باید حداقل یک حرف کوچک انگلیسی داشته باشد")
        
        # بررسی اعداد
        if not re.search(r'\d', password):
            raise SecurityError("رمز عبور باید حداقل یک عدد داشته باشد")
        
        # بررسی کاراکترهای خاص
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            raise SecurityError("رمز عبور باید حداقل یک کاراکتر خاص داشته باشد")
        
        # بررسی رمزهای عبور رایج
        common_passwords = [
            '12345678', 'password', 'qwerty123', 'admin123',
            '123456789', '1234567890', '123123123', '11111111'
        ]
        if password.lower() in common_passwords:
            raise SecurityError("لطفا از رمز عبور قوی‌تری استفاده کنید")
        
        # بررسی توالی کاراکترها
        if re.search(r'(.)\1{3,}', password):
            raise SecurityError("رمز عبور نباید شامل توالی یکسان کاراکترها باشد")
        
        # بررسی توالی اعداد
        if re.search(r'(0123|1234|2345|3456|4567|5678|6789|7890)', password):
            raise SecurityError("رمز عبور نباید شامل توالی اعداد باشد")
    
    def _needs_rehash(self, hashed_password: str) -> bool:
        """بررسی نیاز به rehash کردن رمز عبور"""
        if hashed_password.startswith("$argon2"):
            return self.argon2_context.needs_update(hashed_password)
        else:
            return self.bcrypt_context.needs_update(hashed_password)
    
    def generate_strong_password(self, length: int = 16) -> str:
        """
        تولید رمز عبور قوی تصادفی
        """
        if length < 12:
            length = 12
        
        # کاراکترهای مجاز
        lower = 'abcdefghijklmnopqrstuvwxyz'
        upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
        digits = '0123456789'
        special = '!@#$%^&*(),.?":{}|<>'
        
        # حداقل یک از هر نوع
        password = [
            secrets.choice(lower),
            secrets.choice(upper),
            secrets.choice(digits),
            secrets.choice(special)
        ]
        
        # بقیه کاراکترها
        all_chars = lower + upper + digits + special
        password += [secrets.choice(all_chars) for _ in range(length - 4)]
        
        # مخلوط کردن
        secrets.SystemRandom().shuffle(password)
        
        return ''.join(password)
    
    # ==================== JWT Tokens ====================
    
    def create_access_token(
        self,
        subject: Union[str, int],
        data: Optional[Dict[str, Any]] = None,
        scopes: Optional[List[str]] = None,
        device_id: Optional[str] = None
    ) -> Dict[str, str]:
        """
        ایجاد access token با claims پیشرفته
        """
        now = datetime.utcnow()
        expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
        
        to_encode = {
            "sub": str(subject),
            "iat": now,
            "exp": expire,
            "jti": str(uuid4()),  # JWT ID برای جلوگیری از replay
            "type": "access",
            "version": "1.0"
        }
        
        if data:
            to_encode.update(data)
        
        if scopes:
            to_encode["scp"] = scopes
        
        if device_id:
            to_encode["did"] = device_id
        
        # اضافه کردن امضا با HMAC
        token = jwt.encode(
            to_encode,
            settings.SECRET_KEY.get_secret_value(),
            algorithm=settings.ALGORITHM,
            headers={"kid": "1"}  # Key ID برای rotation
        )
        
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            "expires_at": expire.isoformat(),
            "jti": to_encode["jti"]
        }
    
    def create_refresh_token(
        self,
        subject: Union[str, int],
        device_id: Optional[str] = None,
        remember_me: bool = False
    ) -> Dict[str, str]:
        """
        ایجاد refresh token با قابلیت remember me
        """
        now = datetime.utcnow()
        
        # مدت زمان بیشتر برای remember me
        if remember_me:
            expire_days = settings.REFRESH_TOKEN_EXPIRE_DAYS * 2
        else:
            expire_days = settings.REFRESH_TOKEN_EXPIRE_DAYS
        
        expire = now + timedelta(days=expire_days)
        
        to_encode = {
            "sub": str(subject),
            "iat": now,
            "exp": expire,
            "jti": str(uuid4()),
            "type": "refresh",
            "rmb": remember_me,
            "version": "1.0"
        }
        
        if device_id:
            to_encode["did"] = device_id
            # اضافه کردن fingerprint دستگاه
            to_encode["dfp"] = self._generate_device_fingerprint(device_id)
        
        token = jwt.encode(
            to_encode,
            settings.SECRET_KEY.get_secret_value(),
            algorithm=settings.ALGORITHM
        )
        
        # ایجاد refresh token hash برای ذخیره امن در دیتابیس
        refresh_token_hash = self._hash_token(token)
        
        return {
            "refresh_token": token,
            "refresh_token_hash": refresh_token_hash,
            "expires_in": expire_days * 24 * 60 * 60,
            "expires_at": expire.isoformat(),
            "jti": to_encode["jti"],
            "remember_me": remember_me
        }
    
    def create_verify_token(self, email: str, purpose: str = "email_verification") -> str:
        """
        ایجاد توکن تأیید با purpose مشخص
        """
        now = datetime.utcnow()
        expire = now + timedelta(days=settings.VERIFY_TOKEN_EXPIRE_DAYS)
        
        to_encode = {
            "email": email,
            "iat": now,
            "exp": expire,
            "jti": str(uuid4()),
            "type": "verify",
            "purpose": purpose,
            "version": "1.0"
        }
        
        return jwt.encode(
            to_encode,
            settings.SECRET_KEY.get_secret_value(),
            algorithm=settings.ALGORITHM
        )
    
    def create_reset_token(self, email: str) -> Dict[str, Any]:
        """
        ایجاد توکن بازنشانی رمز عبور
        """
        now = datetime.utcnow()
        expire = now + timedelta(hours=settings.RESET_TOKEN_EXPIRE_HOURS)
        
        to_encode = {
            "email": email,
            "iat": now,
            "exp": expire,
            "jti": str(uuid4()),
            "type": "reset",
            "version": "1.0"
        }
        
        token = jwt.encode(
            to_encode,
            settings.SECRET_KEY.get_secret_value(),
            algorithm=settings.ALGORITHM
        )
        
        # ایجاد short code برای SMS/Email
        short_code = self._generate_short_code()
        
        return {
            "token": token,
            "short_code": short_code,
            "expires_in": settings.RESET_TOKEN_EXPIRE_HOURS * 3600,
            "expires_at": expire.isoformat()
        }
    
    def verify_token(
        self,
        token: str,
        expected_type: Optional[str] = None,
        expected_subject: Optional[str] = None,
        check_blacklist: bool = True
    ) -> Dict[str, Any]:
        """
        اعتبارسنجی token با بررسی‌های پیشرفته
        """
        try:
            # بررسی blacklist
            if check_blacklist and self._is_token_blacklisted(token):
                raise InvalidTokenError("توکن باطل شده است")
            
            payload = jwt.decode(
                token,
                settings.SECRET_KEY.get_secret_value(),
                algorithms=[settings.ALGORITHM],
                options={
                    "require": ["exp", "iat", "type"],
                    "verify_aud": False
                }
            )
            
            # بررسی type
            if expected_type and payload.get("type") != expected_type:
                raise InvalidTokenError(f"نوع توکن اشتباه است. انتظار: {expected_type}")
            
            # بررسی subject
            if expected_subject and payload.get("sub") != str(expected_subject):
                raise InvalidTokenError("توکن متعلق به کاربر دیگری است")
            
            # بررسی نسخه
            if payload.get("version") != "1.0":
                raise InvalidTokenError("نسخه توکن نامعتبر است")
            
            # بررسی issued at (توکن‌های صادر شده در آینده)
            iat = datetime.fromtimestamp(payload["iat"])
            if iat > datetime.utcnow() + timedelta(minutes=5):
                raise InvalidTokenError("توکن در آینده صادر شده است")
            
            return payload
            
        except ExpiredSignatureError:
            raise ExpiredTokenError()
        except JWTError as e:
            raise InvalidTokenError(f"توکن نامعتبر: {str(e)}")
    
    def rotate_tokens(
        self,
        refresh_token: str,
        subject: str,
        device_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Rotate tokens: باطل کردن توکن قدیمی و ایجاد جدید
        """
        try:
            # اعتبارسنجی refresh token
            payload = self.verify_token(refresh_token, expected_type="refresh")
            
            # بررسی subject
            if payload.get("sub") != str(subject):
                raise InvalidTokenError("توکن متعلق به کاربر دیگری است")
            
            # باطل کردن refresh token قدیمی
            self.blacklist_token(refresh_token, "token_rotation")
            
            # ایجاد توکن‌های جدید
            access_token_data = self.create_access_token(
                subject=subject,
                device_id=device_id
            )
            
            refresh_token_data = self.create_refresh_token(
                subject=subject,
                device_id=device_id,
                remember_me=payload.get("rmb", False)
            )
            
            return {
                **access_token_data,
                "refresh_token": refresh_token_data["refresh_token"],
                "refresh_token_hash": refresh_token_data["refresh_token_hash"]
            }
            
        except (ExpiredTokenError, InvalidTokenError):
            raise
        except Exception as e:
            raise SecurityError(f"خطا در rotate tokens: {str(e)}")
    
    def blacklist_token(self, token: str, reason: str = "logout") -> None:
        """
        اضافه کردن توکن به blacklist
        """
        try:
            payload = jwt.decode(
                token,
                settings.SECRET_KEY.get_secret_value(),
                algorithms=[settings.ALGORITHM],
                options={"verify_exp": False}  # برای باطل کردن توکن‌های منقضی شده
            )
            
            jti = payload.get("jti")
            exp = payload.get("exp")
            
            if jti and exp:
                # در اینجا باید در Redis یا دیتابیس ذخیره شود
                # مثال: redis.setex(f"blacklist:{jti}", exp - time.time(), reason)
                pass
                
        except JWTError:
            # اگر توکن نامعتبر است، نیازی به blacklist نیست
            pass
    
    def _is_token_blacklisted(self, token: str) -> bool:
        """
        بررسی blacklist بودن توکن
        """
        try:
            payload = jwt.decode(
                token,
                settings.SECRET_KEY.get_secret_value(),
                algorithms=[settings.ALGORITHM],
                options={"verify_exp": False}
            )
            
            jti = payload.get("jti")
            if jti:
                # بررسی در Redis
                # return redis.exists(f"blacklist:{jti}")
                return False
                
            return False
            
        except JWTError:
            return False
    
    def _hash_token(self, token: str) -> str:
        """هش کردن توکن برای ذخیره امن"""
        return hashlib.sha256(token.encode()).hexdigest()
    
    def _generate_device_fingerprint(self, device_id: str) -> str:
        """ایجاد fingerprint برای دستگاه"""
        fingerprint_data = f"{device_id}_{settings.SECRET_KEY.get_secret_value()}"
        return hashlib.sha256(fingerprint_data.encode()).hexdigest()[:16]
    
    def _generate_short_code(self) -> str:
        """ایجاد کد کوتاه ۶ رقمی"""
        return str(secrets.randbelow(1000000)).zfill(6)
    
    # ==================== Encryption/Decryption ====================
    
    def _derive_encryption_key(self, secret_key: str) -> bytes:
        """استخراج کلید encryption از secret key"""
        salt = b'mofa_enterprise_salt'
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
            backend=default_backend()
        )
        return base64.urlsafe_b64encode(kdf.derive(secret_key.encode()))
    
    def encrypt_data(self, data: str) -> str:
        """Encrypt داده‌ها"""
        return self.cipher_suite.encrypt(data.encode()).decode()
    
    def decrypt_data(self, encrypted_data: str) -> str:
        """Decrypt داده‌ها"""
        try:
            return self.cipher_suite.decrypt(encrypted_data.encode()).decode()
        except Exception as e:
            raise SecurityError(f"خطا در decrypt داده: {str(e)}")
    
    def encrypt_dict(self, data: Dict[str, Any]) -> str:
        """Encrypt یک dictionary"""
        import json
        json_str = json.dumps(data)
        return self.encrypt_data(json_str)
    
    def decrypt_dict(self, encrypted_data: str) -> Dict[str, Any]:
        """Decrypt به dictionary"""
        import json
        decrypted = self.decrypt_data(encrypted_data)
        return json.loads(decrypted)
    
    # ==================== Two-Factor Authentication ====================
    
    def generate_2fa_secret(self) -> Dict[str, str]:
        """تولید secret برای 2FA"""
        secret = pyotp.random_base32()
        return {
            "secret": secret,
            "uri": pyotp.totp.TOTP(secret).provisioning_uri(
                name="MOFA Enterprise",
                issuer_name="MOFA Co."
            ),
            "backup_codes": self._generate_backup_codes()
        }
    
    def generate_2fa_qr_code(self, secret: str, email: str) -> BytesIO:
        """تولید QR code برای 2FA"""
        totp = pyotp.TOTP(secret)
        uri = totp.provisioning_uri(
            name=email,
            issuer_name="MOFA Enterprise"
        )
        
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=10,
            border=4,
        )
        qr.add_data(uri)
        qr.make(fit=True)
        
        img = qr.make_image(fill_color="black", back_color="white")
        
        # ذخیره در BytesIO
        img_bytes = BytesIO()
        img.save(img_bytes, format='PNG')
        img_bytes.seek(0)
        
        return img_bytes
    
    def verify_2fa_code(
        self, 
        secret: str, 
        code: str, 
        backup_codes: Optional[List[str]] = None
    ) -> bool:
        """
        بررسی کد 2FA
        """
        totp = pyotp.TOTP(secret)
        
        # بررسی کد اصلی
        if totp.verify(code, valid_window=1):  # allow 30 seconds before/after
            return True
        
        # بررسی backup codes
        if backup_codes and code in backup_codes:
            # حذف backup code استفاده شده
            backup_codes.remove(code)
            return True
        
        return False
    
    def _generate_backup_codes(self, count: int = 10) -> List[str]:
        """تولید backup codes برای 2FA"""
        codes = []
        for _ in range(count):
            # 8 کاراکتر، حروف بزرگ و اعداد
            code = ''.join(secrets.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567') 
                          for _ in range(8))
            codes.append(code)
        return codes
    
    # ==================== CSRF Protection ====================
    
    def generate_csrf_token(self) -> str:
        """تولید CSRF token"""
        return secrets.token_urlsafe(32)
    
    def verify_csrf_token(self, token: str, expected_token: str) -> bool:
        """بررسی CSRF token"""
        return hmac.compare_digest(token, expected_token)
    
    # ==================== Rate Limiting ====================
    
    def get_rate_limit_key(
        self, 
        identifier: str, 
        action: str
    ) -> str:
        """ایجاد key برای rate limiting"""
        key_data = f"{identifier}:{action}"
        return hashlib.sha256(key_data.encode()).hexdigest()
    
    def check_rate_limit(
        self, 
        key: str, 
        limit: int, 
        window: int
    ) -> Tuple[bool, Dict[str, Any]]:
        """
        بررسی rate limit
        
        Returns:
            (is_allowed, details)
        """
        # در اینجا باید با Redis چک شود
        # current = redis.get(key)
        # if current and int(current) >= limit:
        #     return False, {"retry_after": window}
        # return True, {}
        return True, {}
    
    # ==================== Security Headers ====================
    
    def get_security_headers(self) -> Dict[str, str]:
        """دریافت headerهای امنیتی"""
        headers = {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "X-XSS-Protection": "1; mode=block",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        }
        
        if settings.ENVIRONMENT == "production":
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        
        return headers
    
    # ==================== Audit Logging ====================
    
    def log_security_event(
        self,
        event_type: str,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        severity: str = "INFO"
    ) -> None:
        """لاگ رویدادهای امنیتی"""
        log_entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "event_type": event_type,
            "user_id": user_id,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "details": details or {},
            "severity": severity
        }
        
        # در اینجا باید به سیستم لاگینگ ارسال شود
        # logger.log(severity, f"Security Event: {json.dumps(log_entry)}")
        pass


# Singleton instance for easy access
security_manager = SecurityManager()

# Helper functions for backward compatibility
def get_password_hash(password: str) -> str:
    return security_manager.get_password_hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    is_valid, _ = security_manager.verify_password(plain_password, hashed_password)
    return is_valid

def create_access_token(data: Dict[str, Any]) -> str:
    return security_manager.create_access_token(data["sub"], data)["access_token"]

def create_refresh_token(data: Dict[str, Any]) -> str:
    return security_manager.create_refresh_token(data["sub"])["refresh_token"]

def create_verify_token(email: str) -> str:
    return security_manager.create_verify_token(email)

def create_reset_token(email: str) -> str:
    return security_manager.create_reset_token(email)["token"]

def verify_token(token: str, expected_type: Optional[str] = None) -> Dict[str, Any]:
    return security_manager.verify_token(token, expected_type)
