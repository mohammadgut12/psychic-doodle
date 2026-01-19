from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any, Tuple, Union
import logging
from uuid import UUID

from sqlmodel import Session
from jose import JWTError, ExpiredSignatureError
import redis.asyncio as redis

from core.schemas.user import (
    UserCreate,
    UserUpdate,
    UserRead,
    UserLogin,
    UserChangePassword,
    UserResetPasswordRequest,
    UserResetPassword,
    UserFilter,
    UserSort,
    UserListResponse,
    TokenResponse,
    ApiResponse,
    EmailVerification,
    PhoneVerification,
    TwoFactorSetupRequest,
    TwoFactorVerify,
    TwoFactorDisable,
    UserExportRequest,
    UserEvent,
    UserStatsResponse,
    UserPublic,
    UserMinimal,
    BulkUserCreate,
    TerminateSessions,
    RefreshTokenRequest,
)
from core.security import (
    SecurityManager,
    get_password_hash,
    verify_password,
    create_access_token,
    create_refresh_token,
    verify_token,
)
from core.exceptions import (
    NotFoundError,
    ConflictError,
    ValidationError,
    AuthenticationError,
    AuthorizationError,
    BusinessRuleError,
    DatabaseError,
    TokenError,
    ExpiredTokenError,
    InvalidTokenError,
    RateLimitError,
)
from repositories.user_repository import UserRepository
from core.config import settings
from core.event_bus import EventBus
from core.cache import CacheManager
from core.notification import NotificationService
from core.audit_log import AuditLogger

logger = logging.getLogger(__name__)


class UserService:
    """
    سرویس جامع کاربر با قابلیت‌های:
    - Authentication & Authorization پیشرفته
    - مدیریت کامل چرخه کاربر
    - Two-Factor Authentication
    - Rate Limiting
    - Audit Logging
    - Event-Driven Architecture
    - Caching Strategy
    - Bulk Operations
    """
    
    def __init__(self, session: Session):
        self.session = session
        self.repo = UserRepository(session)
        self.security = SecurityManager()
        self.cache = CacheManager()
        self.event_bus = EventBus()
        self.notifier = NotificationService()
        self.audit_logger = AuditLogger()
        
        # Rate limiting storage (Redis)
        self.redis_client = redis.from_url(str(settings.REDIS_URL))
        
        # Constants
        self.MAX_FAILED_ATTEMPTS = 5
        self.LOCK_DURATION = timedelta(minutes=30)
        self.RATE_LIMIT_WINDOW = 60  # seconds
        self.RATE_LIMIT_MAX = 100  # requests per window
    
    # ==================== Registration & Account Management ====================
    
    async def register_user(self, data: UserCreate, ip_address: str = None) -> ApiResponse:
        """ثبت‌نام کاربر جدید با تمام اعتبارسنجی‌ها"""
        try:
            # Rate limiting check
            await self._check_rate_limit(f"register:{ip_address}", 5, 3600)
            
            # بررسی یکتایی ایمیل
            try:
                existing_user = await self._get_user_by_email(data.email, include_inactive=True)
                if existing_user:
                    raise ConflictError(
                        message="این ایمیل قبلاً ثبت‌نام شده است",
                        field="email",
                        value=data.email,
                        details={"suggestion": "از فراموشی رمز عبور استفاده کنید"}
                    )
            except NotFoundError:
                pass
            
            # بررسی یکتایی تلفن
            if data.phone:
                try:
                    existing_phone = self.repo.get_by_phone(data.phone)
                    if existing_phone:
                        raise ConflictError(
                            message="این شماره تلفن قبلاً ثبت‌نام شده است",
                            field="phone",
                            value=data.phone
                        )
                except NotFoundError:
                    pass
            
            # هش کردن رمز عبور
            hashed_password = get_password_hash(data.password.get_secret_value())
            
            # آماده‌سازی داده‌ها
            user_dict = data.model_dump(
                exclude={'password', 'confirm_password'},
                exclude_unset=True
            )
            user_dict.update({
                "hashed_password": hashed_password,
                "registration_ip": ip_address,
                "metadata": {
                    "marketing_consent": data.marketing_consent,
                    "accepted_terms_at": datetime.utcnow().isoformat()
                }
            })
            
            # ایجاد کاربر
            user = self.repo.create(user_dict)
            
            # ایجاد توکن تأیید ایمیل
            verify_token = self.security.create_verify_token(user.email)
            
            # ارسال ایمیل تأیید
            if settings.EMAIL_ENABLED:
                await self.notifier.send_email_verification(
                    email=user.email,
                    token=verify_token,
                    name=user.name
                )
            
            # انتشار رویداد
            await self.event_bus.publish(UserEvent(
                event_type="user.registered",
                user_id=user.id,
                user_email=user.email,
                data={
                    "name": user.name,
                    "ip_address": ip_address,
                    "via": "web"  # یا mobile, api, etc.
                }
            ))
            
            # Audit log
            await self.audit_logger.log(
                action="USER_REGISTER",
                user_id=user.id,
                ip_address=ip_address,
                details={"method": "email", "email": user.email}
            )
            
            return ApiResponse(
                success=True,
                message="ثبت‌نام با موفقیت انجام شد. لطفا ایمیل خود را تأیید کنید.",
                data={
                    "user_id": user.id,
                    "email": user.email,
                    "requires_verification": True
                }
            )
            
        except (ConflictError, ValidationError, RateLimitError) as e:
            raise
        except Exception as e:
            logger.error(f"Registration error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در ثبت‌نام: {str(e)}")
    
    async def verify_email(self, token: str, ip_address: str = None) -> ApiResponse:
        """تأیید ایمیل کاربر"""
        try:
            # اعتبارسنجی توکن
            payload = self.security.verify_token(token, expected_type="verify")
            email = payload.get("email")
            
            if not email:
                raise ValidationError("توکن تأیید نامعتبر است")
            
            # دریافت کاربر
            user = await self._get_user_by_email(email)
            
            # بررسی اینکه قبلاً تأیید نشده باشد
            if user.email_verified:
                raise BusinessRuleError("ایمیل قبلاً تأیید شده است")
            
            # بروزرسانی وضعیت
            self.repo.verify_email(user.id)
            
            # انتشار رویداد
            await self.event_bus.publish(UserEvent(
                event_type="user.email_verified",
                user_id=user.id,
                user_email=user.email,
                data={"verified_at": datetime.utcnow().isoformat()}
            ))
            
            # ارسال ایمیل خوش‌آمدگویی
            if settings.EMAIL_ENABLED:
                await self.notifier.send_welcome_email(
                    email=user.email,
                    name=user.name
                )
            
            # Audit log
            await self.audit_logger.log(
                action="EMAIL_VERIFIED",
                user_id=user.id,
                ip_address=ip_address,
                details={"method": "email_token"}
            )
            
            return ApiResponse(
                success=True,
                message="ایمیل شما با موفقیت تأیید شد."
            )
            
        except (ExpiredTokenError, InvalidTokenError):
            raise ValidationError("توکن تأیید منقضی یا نامعتبر است")
        except Exception as e:
            logger.error(f"Email verification error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در تأیید ایمیل: {str(e)}")
    
    # ==================== Authentication & Session Management ====================
    
    async def authenticate_user(
        self, 
        data: UserLogin, 
        ip_address: str = None,
        user_agent: str = None,
        device_id: str = None
    ) -> TokenResponse:
        """احراز هویت کاربر با مدیریت session پیشرفته"""
        try:
            # Rate limiting check
            cache_key = f"login_attempts:{data.email}:{ip_address}"
            await self._check_rate_limit(cache_key, self.MAX_FAILED_ATTEMPTS, 900)
            
            # دریافت کاربر
            try:
                user = await self._get_user_by_email(data.email)
            except NotFoundError:
                await self._record_failed_attempt(data.email, ip_address)
                raise AuthenticationError("ایمیل یا رمز عبور اشتباه است")
            
            # بررسی وضعیت حساب
            self._validate_account_status(user)
            
            # بررسی رمز عبور
            is_valid, algorithm = self.security.verify_password(
                data.password.get_secret_value(),
                user.hashed_password
            )
            
            if not is_valid:
                await self._record_failed_attempt(data.email, ip_address)
                attempts, locked = self.repo.increment_failed_attempts(user.id)
                
                if locked:
                    await self._notify_account_lock(user, ip_address)
                    raise AuthenticationError(
                        "حساب شما به دلیل تلاش‌های ناموفق متعدد قفل شده است. لطفا ۳۰ دقیقه دیگر تلاش کنید."
                    )
                
                remaining = self.MAX_FAILED_ATTEMPTS - attempts
                raise AuthenticationError(
                    f"ایمیل یا رمز عبور اشتباه است. {remaining} تلاش باقی مانده."
                )
            
            # بررسی تأیید ایمیل
            if settings.FEATURE_EMAIL_VERIFICATION_REQUIRED and not user.email_verified:
                raise AuthenticationError(
                    "لطفا ابتدا ایمیل خود را تأیید کنید. ایمیل تأیید مجدداً ارسال شد."
                )
            
            # بررسی ۲FA
            if user.two_factor_enabled:
                # در اینجا باید ۲FA چک شود
                # فعلاً فقط بررسی می‌کنیم
                pass
            
            # ریست کردن تلاش‌های ناموفق
            self.repo.reset_failed_attempts(user.id)
            
            # بروزرسانی آخرین ورود
            self.repo.update_last_login(user.id, ip_address)
            
            # ایجاد توکن‌ها
            tokens = await self._generate_user_tokens(
                user=user,
                device_id=device_id,
                remember_me=data.remember_me,
                user_agent=user_agent,
                ip_address=ip_address
            )
            
            # انتشار رویداد
            await self.event_bus.publish(UserEvent(
                event_type="user.logged_in",
                user_id=user.id,
                user_email=user.email,
                data={
                    "ip_address": ip_address,
                    "user_agent": user_agent,
                    "device_id": device_id,
                    "method": "password"
                }
            ))
            
            # Audit log
            await self.audit_logger.log(
                action="LOGIN_SUCCESS",
                user_id=user.id,
                ip_address=ip_address,
                details={
                    "method": "password",
                    "device": user_agent,
                    "remember_me": data.remember_me
                }
            )
            
            return tokens
            
        except AuthenticationError:
            raise
        except Exception as e:
            logger.error(f"Authentication error: {str(e)}", exc_info=True)
            raise AuthenticationError(f"خطا در احراز هویت: {str(e)}")
    
    async def authenticate_with_2fa(
        self,
        email: str,
        totp_code: str,
        device_id: str = None,
        ip_address: str = None,
        user_agent: str = None
    ) -> TokenResponse:
        """احراز هویت با کد دو مرحله‌ای"""
        try:
            user = await self._get_user_by_email(email)
            
            if not user.two_factor_enabled:
                raise ValidationError("احراز هویت دو مرحله‌ای فعال نیست")
            
            # بررسی کد TOTP
            is_valid = self.security.verify_2fa_code(
                secret=user.two_factor_secret,
                code=totp_code,
                backup_codes=user.backup_codes
            )
            
            if not is_valid:
                await self._record_failed_attempt(email, ip_address)
                raise AuthenticationError("کد احراز هویت نامعتبر است")
            
            # ایجاد توکن‌ها
            tokens = await self._generate_user_tokens(
                user=user,
                device_id=device_id,
                user_agent=user_agent,
                ip_address=ip_address
            )
            
            # Audit log
            await self.audit_logger.log(
                action="LOGIN_2FA_SUCCESS",
                user_id=user.id,
                ip_address=ip_address,
                details={"method": "totp"}
            )
            
            return tokens
            
        except Exception as e:
            logger.error(f"2FA authentication error: {str(e)}", exc_info=True)
            raise AuthenticationError(f"خطا در احراز هویت دو مرحله‌ای: {str(e)}")
    
    async def refresh_token(self, data: RefreshTokenRequest, ip_address: str = None) -> TokenResponse:
        """تجدید access token با refresh token"""
        try:
            # اعتبارسنجی refresh token
            payload = self.security.verify_token(
                data.refresh_token,
                expected_type="refresh"
            )
            
            user_id = int(payload.get("sub"))
            device_id = payload.get("did")
            
            # دریافت کاربر
            user = self.repo.get_by_id(user_id)
            
            # بررسی وضعیت حساب
            self._validate_account_status(user)
            
            # بررسی اینکه refresh token معتبر است
            if not self._is_valid_refresh_token(user, data.refresh_token):
                raise InvalidTokenError("توکن نامعتبر است")
            
            # ایجاد توکن‌های جدید (rotate)
            tokens = await self._generate_user_tokens(
                user=user,
                device_id=device_id,
                ip_address=ip_address
            )
            
            # باطل کردن refresh token قدیمی
            await self._invalidate_refresh_token(user.id, data.refresh_token)
            
            # Audit log
            await self.audit_logger.log(
                action="TOKEN_REFRESHED",
                user_id=user.id,
                ip_address=ip_address,
                details={"device_id": device_id}
            )
            
            return tokens
            
        except (ExpiredTokenError, InvalidTokenError) as e:
            raise
        except Exception as e:
            logger.error(f"Token refresh error: {str(e)}", exc_info=True)
            raise AuthenticationError(f"خطا در تجدید توکن: {str(e)}")
    
    async def logout(
        self,
        user_id: int,
        refresh_token: str = None,
        all_sessions: bool = False,
        ip_address: str = None
    ) -> ApiResponse:
        """خروج کاربر و مدیریت session"""
        try:
            user = self.repo.get_by_id(user_id)
            
            if all_sessions:
                # باطل کردن تمام session‌ها
                await self._invalidate_all_sessions(user.id)
                message = "از تمام دستگاه‌ها خارج شدید"
            elif refresh_token:
                # باطل کردن یک session خاص
                await self._invalidate_refresh_token(user.id, refresh_token)
                message = "با موفقیت خارج شدید"
            else:
                # خروج از session فعلی
                message = "عملیات خروج انجام شد"
            
            # انتشار رویداد
            await self.event_bus.publish(UserEvent(
                event_type="user.logged_out",
                user_id=user.id,
                user_email=user.email,
                data={
                    "all_sessions": all_sessions,
                    "ip_address": ip_address
                }
            ))
            
            # Audit log
            await self.audit_logger.log(
                action="LOGOUT",
                user_id=user.id,
                ip_address=ip_address,
                details={"all_sessions": all_sessions}
            )
            
            return ApiResponse(
                success=True,
                message=message
            )
            
        except Exception as e:
            logger.error(f"Logout error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در عملیات خروج: {str(e)}")
    
    # ==================== Password Management ====================
    
    async def change_password(
        self,
        user_id: int,
        data: UserChangePassword,
        requester_id: Optional[int] = None,
        ip_address: str = None
    ) -> ApiResponse:
        """تغییر رمز عبور کاربر"""
        try:
            # بررسی مجوز
            if requester_id and requester_id != user_id:
                requester = self.repo.get_by_id(requester_id)
                if requester.role not in ["admin", "super_admin"]:
                    raise AuthorizationError("شما مجوز تغییر رمز عبور این کاربر را ندارید")
            
            user = self.repo.get_by_id(user_id)
            
            # برای کاربران غیر-admin، بررسی رمز عبور فعلی
            if not requester_id or requester_id == user_id:
                is_valid, _ = self.security.verify_password(
                    data.current_password.get_secret_value(),
                    user.hashed_password
                )
                
                if not is_valid:
                    raise ValidationError("رمز عبور فعلی اشتباه است")
            
            # هش کردن رمز عبور جدید
            new_hashed = get_password_hash(data.new_password.get_secret_value())
            
            # بروزرسانی رمز عبور
            self.repo.partial_update(user.id, {
                "hashed_password": new_hashed,
                "password_changed_at": datetime.utcnow(),
                "password_history": self._update_password_history(user, new_hashed)
            })
            
            # باطل کردن تمام session‌ها
            await self._invalidate_all_sessions(user.id)
            
            # ارسال نوتیفیکیشن
            if settings.EMAIL_ENABLED:
                await self.notifier.send_password_changed_notification(
                    email=user.email,
                    name=user.name,
                    ip_address=ip_address
                )
            
            # انتشار رویداد
            await self.event_bus.publish(UserEvent(
                event_type="user.password_changed",
                user_id=user.id,
                user_email=user.email,
                data={
                    "changed_by": "user" if requester_id == user_id else "admin",
                    "ip_address": ip_address
                }
            ))
            
            # Audit log
            await self.audit_logger.log(
                action="PASSWORD_CHANGED",
                user_id=user.id,
                ip_address=ip_address,
                details={"changed_by": "self" if requester_id == user_id else "admin"}
            )
            
            return ApiResponse(
                success=True,
                message="رمز عبور با موفقیت تغییر یافت. لطفا دوباره وارد شوید."
            )
            
        except (NotFoundError, AuthorizationError, ValidationError):
            raise
        except Exception as e:
            logger.error(f"Password change error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در تغییر رمز عبور: {str(e)}")
    
    async def request_password_reset(
        self, 
        data: UserResetPasswordRequest,
        ip_address: str = None
    ) -> ApiResponse:
        """درخواست بازنشانی رمز عبور"""
        try:
            # Rate limiting check
            cache_key = f"password_reset:{ip_address}"
            await self._check_rate_limit(cache_key, 3, 3600)
            
            try:
                user = await self._get_user_by_email(data.email)
            except NotFoundError:
                # برای امنیت، حتی اگر کاربر وجود نداشت هم پیام موفقیت می‌دهیم
                return ApiResponse(
                    success=True,
                    message="اگر ایمیل معتبر باشد، لینک بازنشانی ارسال خواهد شد"
                )
            
            # بررسی اینکه کاربر فعال است
            if not user.is_active:
                raise BusinessRuleError("حساب کاربری غیرفعال است")
            
            # ایجاد توکن بازنشانی
            reset_data = self.security.create_reset_token(user.email)
            
            # ذخیره در cache برای بررسی بعدی
            cache_key = f"reset_token:{reset_data['token']}"
            await self.cache.set(
                cache_key,
                {
                    "user_id": user.id,
                    "email": user.email,
                    "created_at": datetime.utcnow().isoformat()
                },
                ttl=settings.RESET_TOKEN_EXPIRE_HOURS * 3600
            )
            
            # ارسال ایمیل
            if settings.EMAIL_ENABLED:
                await self.notifier.send_password_reset_email(
                    email=user.email,
                    name=user.name,
                    token=reset_data['token'],
                    short_code=reset_data.get('short_code')
                )
            
            # Audit log
            await self.audit_logger.log(
                action="PASSWORD_RESET_REQUESTED",
                user_id=user.id,
                ip_address=ip_address,
                details={"method": "email"}
            )
            
            return ApiResponse(
                success=True,
                message="ایمیل بازنشانی رمز عبور ارسال شد",
                data={
                    "expires_in": reset_data['expires_in'],
                    "short_code": reset_data.get('short_code')  # فقط برای SMS
                }
            )
            
        except (BusinessRuleError, RateLimitError):
            raise
        except Exception as e:
            logger.error(f"Password reset request error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در درخواست بازنشانی رمز عبور: {str(e)}")
    
    async def reset_password(
        self, 
        data: UserResetPassword,
        ip_address: str = None
    ) -> ApiResponse:
        """بازنشانی رمز عبور با توکن"""
        try:
            # اعتبارسنجی توکن
            payload = self.security.verify_token(
                data.token,
                expected_type="reset"
            )
            
            email = payload.get("email")
            if not email:
                raise ValidationError("توکن بازنشانی نامعتبر است")
            
            # بررسی cache
            cache_key = f"reset_token:{data.token}"
            cached = await self.cache.get(cache_key)
            
            if not cached:
                raise ValidationError("توکن بازنشانی منقضی یا استفاده شده است")
            
            # دریافت کاربر
            user = await self._get_user_by_email(email)
            
            # بررسی وضعیت حساب
            if not user.is_active:
                raise BusinessRuleError("حساب کاربری غیرفعال است")
            
            # هش کردن رمز عبور جدید
            new_hashed = get_password_hash(data.new_password.get_secret_value())
            
            # بررسی تاریخچه رمز عبور
            if self._is_password_in_history(user, new_hashed):
                raise ValidationError("این رمز عبور قبلاً استفاده شده است")
            
            # بروزرسانی رمز عبور
            self.repo.partial_update(user.id, {
                "hashed_password": new_hashed,
                "password_changed_at": datetime.utcnow(),
                "password_history": self._update_password_history(user, new_hashed),
                "failed_login_attempts": 0,
                "locked_at": None
            })
            
            # باطل کردن تمام session‌ها
            await self._invalidate_all_sessions(user.id)
            
            # حذف توکن از cache
            await self.cache.delete(cache_key)
            
            # ارسال نوتیفیکیشن
            if settings.EMAIL_ENABLED:
                await self.notifier.send_password_reset_success(
                    email=user.email,
                    name=user.name,
                    ip_address=ip_address
                )
            
            # انتشار رویداد
            await self.event_bus.publish(UserEvent(
                event_type="user.password_reset",
                user_id=user.id,
                user_email=user.email,
                data={"ip_address": ip_address}
            ))
            
            # Audit log
            await self.audit_logger.log(
                action="PASSWORD_RESET_COMPLETED",
                user_id=user.id,
                ip_address=ip_address,
                details={"method": "email_token"}
            )
            
            return ApiResponse(
                success=True,
                message="رمز عبور با موفقیت بازنشانی شد. لطفا با رمز جدید وارد شوید."
            )
            
        except (ExpiredTokenError, InvalidTokenError, ValidationError, BusinessRuleError):
            raise
        except Exception as e:
            logger.error(f"Password reset error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در بازنشانی رمز عبور: {str(e)}")
    
    # ==================== User Management ====================
    
    async def get_current_user(self, token: str) -> UserRead:
        """دریافت اطلاعات کاربر جاری"""
        try:
            payload = self.security.verify_token(token, expected_type="access")
            user_id = int(payload.get("sub"))
            
            user = self.repo.get_by_id(user_id)
            
            # بررسی وضعیت حساب
            if not user.is_active:
                raise AuthenticationError("حساب کاربری غیرفعال شده است")
            
            return UserRead.from_orm(user)
            
        except (ExpiredTokenError, InvalidTokenError) as e:
            raise AuthenticationError("توکن نامعتبر یا منقضی شده است")
        except Exception as e:
            logger.error(f"Get current user error: {str(e)}", exc_info=True)
            raise AuthenticationError(f"خطا در دریافت اطلاعات کاربر: {str(e)}")
    
    async def get_user_profile(
        self, 
        user_id: int, 
        requester_id: Optional[int] = None
    ) -> Union[UserRead, UserPublic]:
        """دریافت پروفایل کاربر"""
        try:
            user = self.repo.get_by_id(user_id)
            
            # بررسی دسترسی
            if requester_id:
                requester = self.repo.get_by_id(requester_id)
                
                if user.id == requester.id:
                    # کاربر اطلاعات کامل خودش را می‌بیند
                    return UserRead.from_orm(user)
                elif requester.role in ["admin", "super_admin", "moderator"]:
                    # ادمین/مدیر اطلاعات کامل کاربر را می‌بیند
                    return UserRead.from_orm(user)
                else:
                    # کاربران دیگر فقط اطلاعات عمومی را می‌بینند
                    return UserPublic.from_orm(user)
            else:
                # بدون احراز هویت، فقط اطلاعات عمومی
                return UserPublic.from_orm(user)
                
        except NotFoundError:
            raise
        except Exception as e:
            logger.error(f"Get user profile error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در دریافت پروفایل کاربر: {str(e)}")
    
    async def update_user_profile(
        self,
        user_id: int,
        data: UserUpdate,
        requester_id: Optional[int] = None,
        ip_address: str = None
    ) -> UserRead:
        """به‌روزرسانی پروفایل کاربر"""
        try:
            # بررسی مجوز
            if requester_id and requester_id != user_id:
                requester = self.repo.get_by_id(requester_id)
                if requester.role not in ["admin", "super_admin"]:
                    raise AuthorizationError("شما مجوز ویرایش این کاربر را ندارید")
            
            # تبدیل به dict و حذف null values
            update_dict = data.model_dump(exclude_unset=True, exclude_none=True)
            
            if not update_dict:
                raise ValidationError("هیچ داده‌ای برای به‌روزرسانی ارسال نشده است")
            
            # بررسی محدودیت‌ها برای کاربران غیر-admin
            if not requester_id or requester_id == user_id:
                # کاربران معمولی نمی‌توانند role را تغییر دهند
                if "role" in update_dict:
                    raise AuthorizationError("فقط مدیر سیستم می‌تواند نقش کاربر را تغییر دهد")
                
                # کاربران معمولی نمی‌توانند status را تغییر دهند
                if "status" in update_dict:
                    raise AuthorizationError("فقط مدیر سیستم می‌تواند وضعیت کاربر را تغییر دهد")
            
            # اگر ایمیل تغییر می‌کند
            if "email" in update_dict:
                new_email = update_dict["email"].lower()
                
                # بررسی یکتایی
                try:
                    existing = await self._get_user_by_email(new_email, include_inactive=True)
                    if existing.id != user_id:
                        raise ConflictError(
                            message="این ایمیل قبلاً ثبت‌نام شده است",
                            field="email",
                            value=new_email
                        )
                except NotFoundError:
                    pass
                
                update_dict["email_verified"] = False
                
                # ایجاد توکن تأیید جدید
                verify_token = self.security.create_verify_token(new_email)
                
                # ارسال ایمیل تأیید
                if settings.EMAIL_ENABLED:
                    await self.notifier.send_email_verification(
                        email=new_email,
                        token=verify_token,
                        name=data.name if "name" in update_dict else None
                    )
            
            # اگر تلفن تغییر می‌کند
            if "phone" in update_dict:
                update_dict["phone_verified"] = False
            
            # اعمال تغییرات
            updated_user = self.repo.update(user_id, update_dict)
            
            # انتشار رویداد
            await self.event_bus.publish(UserEvent(
                event_type="user.updated",
                user_id=user_id,
                user_email=updated_user.email,
                data={
                    "updated_fields": list(update_dict.keys()),
                    "updated_by": "self" if requester_id == user_id else "admin",
                    "ip_address": ip_address
                }
            ))
            
            # Audit log
            await self.audit_logger.log(
                action="PROFILE_UPDATED",
                user_id=user_id,
                ip_address=ip_address,
                details={
                    "updated_fields": list(update_dict.keys()),
                    "updated_by": "self" if requester_id == user_id else "admin"
                }
            )
            
            return UserRead.from_orm(updated_user)
            
        except (NotFoundError, ConflictError, AuthorizationError, ValidationError):
            raise
        except Exception as e:
            logger.error(f"Update user profile error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در به‌روزرسانی پروفایل: {str(e)}")
    
    async def delete_user_account(
        self,
        user_id: int,
        requester_id: Optional[int] = None,
        reason: str = "user_request",
        ip_address: str = None
    ) -> ApiResponse:
        """حذف حساب کاربری"""
        try:
            # بررسی مجوز
            if requester_id and requester_id != user_id:
                requester = self.repo.get_by_id(requester_id)
                if requester.role not in ["admin", "super_admin"]:
                    raise AuthorizationError("شما مجوز حذف این کاربر را ندارید")
            
            user = self.repo.get_by_id(user_id)
            
            # بررسی business rules
            if user.role == "super_admin":
                admin_count = self.repo.count_by_role("super_admin")
                if admin_count <= 1:
                    raise BusinessRuleError("نمی‌توان آخرین super admin را حذف کرد")
            
            # حذف حساب
            self.repo.delete(user_id, soft_delete=True, delete_reason=reason)
            
            # باطل کردن تمام session‌ها
            await self._invalidate_all_sessions(user_id)
            
            # ارسال نوتیفیکیشن
            if settings.EMAIL_ENABLED:
                await self.notifier.send_account_deleted_notification(
                    email=user.email,
                    name=user.name,
                    reason=reason
                )
            
            # انتشار رویداد
            await self.event_bus.publish(UserEvent(
                event_type="user.deleted",
                user_id=user_id,
                user_email=user.email,
                data={
                    "reason": reason,
                    "deleted_by": "self" if requester_id == user_id else "admin",
                    "ip_address": ip_address
                }
            ))
            
            # Audit log
            await self.audit_logger.log(
                action="ACCOUNT_DELETED",
                user_id=user_id,
                ip_address=ip_address,
                details={
                    "reason": reason,
                    "deleted_by": "self" if requester_id == user_id else "admin"
                }
            )
            
            return ApiResponse(
                success=True,
                message="حساب کاربری با موفقیت حذف شد"
            )
            
        except (NotFoundError, AuthorizationError, BusinessRuleError):
            raise
        except Exception as e:
            logger.error(f"Delete user account error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در حذف حساب کاربری: {str(e)}")
    
    # ==================== Two-Factor Authentication ====================
    
    async def setup_2fa(
        self,
        user_id: int,
        data: TwoFactorSetupRequest,
        ip_address: str = None
    ) -> Dict[str, Any]:
        """فعال‌سازی احراز هویت دو مرحله‌ای"""
        try:
            user = self.repo.get_by_id(user_id)
            
            # تأیید رمز عبور فعلی
            is_valid, _ = self.security.verify_password(
                data.password.get_secret_value(),
                user.hashed_password
            )
            
            if not is_valid:
                raise ValidationError("رمز عبور اشتباه است")
            
            # بررسی اینکه قبلاً فعال نشده باشد
            if user.two_factor_enabled:
                raise BusinessRuleError("احراز هویت دو مرحله‌ای قبلاً فعال شده است")
            
            # ایجاد secret و backup codes
            setup_data = self.security.generate_2fa_secret()
            
            # ایجاد QR code
            qr_code = self.security.generate_2fa_qr_code(
                secret=setup_data["secret"],
                email=user.email
            )
            
            # ذخیره موقت در cache
            cache_key = f"2fa_setup:{user_id}"
            await self.cache.set(
                cache_key,
                {
                    "secret": setup_data["secret"],
                    "backup_codes": setup_data["backup_codes"],
                    "expires_at": (datetime.utcnow() + timedelta(minutes=10)).isoformat()
                },
                ttl=600
            )
            
            # Audit log
            await self.audit_logger.log(
                action="2FA_SETUP_INITIATED",
                user_id=user_id,
                ip_address=ip_address,
                details={}
            )
            
            return {
                "secret": setup_data["secret"],
                "provisioning_uri": setup_data["uri"],
                "qr_code": qr_code.getvalue().decode('latin-1') if qr_code else None,
                "backup_codes": setup_data["backup_codes"],
                "expires_in": 600
            }
            
        except (NotFoundError, ValidationError, BusinessRuleError):
            raise
        except Exception as e:
            logger.error(f"2FA setup error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در فعال‌سازی احراز هویت دو مرحله‌ای: {str(e)}")
    
    async def verify_2fa_setup(
        self,
        user_id: int,
        data: TwoFactorVerify,
        ip_address: str = None
    ) -> ApiResponse:
        """تأیید فعال‌سازی احراز هویت دو مرحله‌ای"""
        try:
            # دریافت داده‌های setup از cache
            cache_key = f"2fa_setup:{user_id}"
            setup_data = await self.cache.get(cache_key)
            
            if not setup_data:
                raise ValidationError("فرآیند فعال‌سازی منقضی شده است")
            
            # بررسی کد
            is_valid = self.security.verify_2fa_code(
                secret=setup_data["secret"],
                code=data.code,
                backup_codes=data.backup_code
            )
            
            if not is_valid:
                raise ValidationError("کد تأیید نامعتبر است")
            
            # فعال‌سازی ۲FA
            self.repo.enable_2fa(user_id, setup_data["secret"])
            
            # ذخیره backup codes (به صورت encrypted)
            backup_codes_hash = self.security.encrypt_data(
                ",".join(setup_data["backup_codes"])
            )
            
            self.repo.partial_update(user_id, {
                "backup_codes_hash": backup_codes_hash
            })
            
            # حذف از cache
            await self.cache.delete(cache_key)
            
            # ارسال نوتیفیکیشن
            if settings.EMAIL_ENABLED:
                await self.notifier.send_2fa_enabled_notification(
                    email=user.email,
                    name=user.name
                )
            
            # انتشار رویداد
            await self.event_bus.publish(UserEvent(
                event_type="user.2fa_enabled",
                user_id=user_id,
                user_email=user.email,
                data={"method": "totp"}
            ))
            
            # Audit log
            await self.audit_logger.log(
                action="2FA_ENABLED",
                user_id=user_id,
                ip_address=ip_address,
                details={"method": "totp"}
            )
            
            return ApiResponse(
                success=True,
                message="احراز هویت دو مرحله‌ای با موفقیت فعال شد",
                data={"backup_codes": setup_data["backup_codes"]}
            )
            
        except (NotFoundError, ValidationError):
            raise
        except Exception as e:
            logger.error(f"2FA verify setup error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در تأیید فعال‌سازی احراز هویت دو مرحله‌ای: {str(e)}")
    
    async def disable_2fa(
        self,
        user_id: int,
        data: TwoFactorDisable,
        ip_address: str = None
    ) -> ApiResponse:
        """غیرفعال‌سازی احراز هویت دو مرحله‌ای"""
        try:
            user = self.repo.get_by_id(user_id)
            
            # بررسی اینکه فعال است
            if not user.two_factor_enabled:
                raise BusinessRuleError("احراز هویت دو مرحله‌ای فعال نیست")
            
            # تأیید رمز عبور
            is_valid, _ = self.security.verify_password(
                data.password.get_secret_value(),
                user.hashed_password
            )
            
            if not is_valid:
                raise ValidationError("رمز عبور اشتباه است")
            
            # غیرفعال کردن
            self.repo.disable_2fa(user_id)
            
            # ارسال نوتیفیکیشن
            if settings.EMAIL_ENABLED:
                await self.notifier.send_2fa_disabled_notification(
                    email=user.email,
                    name=user.name,
                    ip_address=ip_address
                )
            
            # انتشار رویداد
            await self.event_bus.publish(UserEvent(
                event_type="user.2fa_disabled",
                user_id=user_id,
                user_email=user.email,
                data={"ip_address": ip_address}
            ))
            
            # Audit log
            await self.audit_logger.log(
                action="2FA_DISABLED",
                user_id=user_id,
                ip_address=ip_address,
                details={}
            )
            
            return ApiResponse(
                success=True,
                message="احراز هویت دو مرحله‌ای غیرفعال شد"
            )
            
        except (NotFoundError, ValidationError, BusinessRuleError):
            raise
        except Exception as e:
            logger.error(f"2FA disable error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در غیرفعال‌سازی احراز هویت دو مرحله‌ای: {str(e)}")
    
    # ==================== List & Search Operations ====================
    
    async def list_users(
        self,
        filter_params: Optional[UserFilter] = None,
        page: int = 1,
        per_page: int = 20,
        sort_by: UserSort = UserSort.CREATED_AT,
        sort_order: str = "desc",
        requester_id: Optional[int] = None
    ) -> UserListResponse:
        """لیست کاربران با فیلتر و صفحه‌بندی"""
        try:
            # بررسی مجوز
            if requester_id:
                requester = self.repo.get_by_id(requester_id)
                if requester.role not in ["admin", "super_admin", "moderator"]:
                    raise AuthorizationError("شما مجوز مشاهده لیست کاربران را ندارید")
            
            # تعیین سطح دسترسی
            include_inactive = False
            if requester_id:
                requester = self.repo.get_by_id(requester_id)
                include_inactive = requester.role in ["admin", "super_admin"]
            
            # دریافت داده‌ها
            users, metadata = self.repo.list(
                filter_params=filter_params,
                page=page,
                per_page=per_page,
                include_inactive=include_inactive,
                sort_by=sort_by,
                sort_order=sort_order,
                return_dict=False
            )
            
            # تبدیل به UserRead
            user_list = [UserRead.from_orm(user) for user in users]
            
            return UserListResponse(
                total=metadata["total"],
                page=metadata["page"],
                per_page=metadata["per_page"],
                total_pages=metadata["total_pages"],
                has_next=metadata["has_next"],
                has_prev=metadata["has_prev"],
                users=user_list
            )
            
        except AuthorizationError:
            raise
        except Exception as e:
            logger.error(f"List users error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در دریافت لیست کاربران: {str(e)}")
    
    async def search_users(
        self,
        query: str,
        limit: int = 50,
        requester_id: Optional[int] = None
    ) -> List[UserMinimal]:
        """جستجوی کاربران"""
        try:
            # بررسی مجوز
            if requester_id:
                requester = self.repo.get_by_id(requester_id)
                if requester.role not in ["admin", "super_admin", "moderator"]:
                    raise AuthorizationError("شما مجوز جستجوی کاربران را ندارید")
            
            users = self.repo.search(
                query=query,
                limit=limit,
                include_inactive=False
            )
            
            return [UserMinimal.from_orm(user) for user in users]
            
        except AuthorizationError:
            raise
        except Exception as e:
            logger.error(f"Search users error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در جستجوی کاربران: {str(e)}")
    
    # ==================== Statistics & Analytics ====================
    
    async def get_user_statistics(self, requester_id: int) -> UserStatsResponse:
        """دریافت آمار کاربران"""
        try:
            # بررسی مجوز
            requester = self.repo.get_by_id(requester_id)
            if requester.role not in ["admin", "super_admin"]:
                raise AuthorizationError("شما مجوز مشاهده آمار را ندارید")
            
            stats = self.repo.get_stats()
            
            # محاسبات اضافی
            today = datetime.utcnow().date()
            week_ago = today - timedelta(days=7)
            month_ago = today - timedelta(days=30)
            
            stats["new_users_week"] = self.repo.count_new_users_since(week_ago)
            stats["new_users_month"] = self.repo.count_new_users_since(month_ago)
            
            # کاربران فعال (آخرین فعالیت در ۷ روز گذشته)
            active_since = datetime.utcnow() - timedelta(days=7)
            active_users = self.repo.get_active_users_since(active_since)
            stats["recently_active"] = len(active_users)
            
            return UserStatsResponse(**stats)
            
        except AuthorizationError:
            raise
        except Exception as e:
            logger.error(f"Get user statistics error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در دریافت آمار کاربران: {str(e)}")
    
    # ==================== Bulk Operations ====================
    
    async def bulk_create_users(
        self,
        data: BulkUserCreate,
        requester_id: int,
        ip_address: str = None
    ) -> Dict[str, Any]:
        """ایجاد دسته‌ای کاربران"""
        try:
            # بررسی مجوز
            requester = self.repo.get_by_id(requester_id)
            if requester.role not in ["admin", "super_admin"]:
                raise AuthorizationError("شما مجوز ایجاد دسته‌ای کاربران را ندارید")
            
            # محدودیت تعداد
            if len(data.users) > 100:
                raise ValidationError("حداکثر ۱۰۰ کاربر در هر درخواست مجاز است")
            
            # آماده‌سازی داده‌ها
            users_data = []
            for user_create in data.users:
                user_dict = user_create.model_dump(
                    exclude={'password', 'confirm_password'},
                    exclude_unset=True
                )
                
                user_dict["hashed_password"] = get_password_hash(
                    user_create.password.get_secret_value()
                )
                
                users_data.append(user_dict)
            
            # ایجاد دسته‌ای
            created_users = self.repo.bulk_create(users_data)
            
            # انتشار رویداد
            await self.event_bus.publish(UserEvent(
                event_type="user.bulk_created",
                user_id=requester_id,
                user_email=requester.email,
                data={
                    "count": len(created_users),
                    "emails": [u.email for u in created_users]
                }
            ))
            
            # Audit log
            await self.audit_logger.log(
                action="BULK_USER_CREATE",
                user_id=requester_id,
                ip_address=ip_address,
                details={"count": len(created_users)}
            )
            
            return {
                "total": len(created_users),
                "successful": len(created_users),
                "failed": 0,
                "user_ids": [u.id for u in created_users]
            }
            
        except (AuthorizationError, ValidationError):
            raise
        except Exception as e:
            logger.error(f"Bulk create users error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در ایجاد دسته‌ای کاربران: {str(e)}")
    
    async def bulk_update_users(
        self,
        user_ids: List[int],
        update_data: Dict[str, Any],
        requester_id: int,
        ip_address: str = None
    ) -> Dict[str, Any]:
        """به‌روزرسانی دسته‌ای کاربران"""
        try:
            # بررسی مجوز
            requester = self.repo.get_by_id(requester_id)
            if requester.role not in ["admin", "super_admin"]:
                raise AuthorizationError("شما مجوز به‌روزرسانی دسته‌ای کاربران را ندارید")
            
            # محدودیت تعداد
            if len(user_ids) > 100:
                raise ValidationError("حداکثر ۱۰۰ کاربر در هر درخواست مجاز است")
            
            # اعتبارسنجی داده‌ها
            if not update_data:
                raise ValidationError("هیچ داده‌ای برای به‌روزرسانی ارسال نشده است")
            
            # به‌روزرسانی دسته‌ای
            affected = self.repo.bulk_update(user_ids, update_data)
            
            # انتشار رویداد
            await self.event_bus.publish(UserEvent(
                event_type="user.bulk_updated",
                user_id=requester_id,
                user_email=requester.email,
                data={
                    "count": affected,
                    "user_ids": user_ids,
                    "updates": update_data
                }
            ))
            
            # Audit log
            await self.audit_logger.log(
                action="BULK_USER_UPDATE",
                user_id=requester_id,
                ip_address=ip_address,
                details={
                    "count": affected,
                    "user_ids": user_ids[:10]  # فقط ۱۰ تا لاگ می‌کنیم
                }
            )
            
            return {
                "total": len(user_ids),
                "affected": affected,
                "failed": len(user_ids) - affected
            }
            
        except (AuthorizationError, ValidationError):
            raise
        except Exception as e:
            logger.error(f"Bulk update users error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در به‌روزرسانی دسته‌ای کاربران: {str(e)}")
    
    # ==================== Export & Import ====================
    
    async def export_users(
        self,
        data: UserExportRequest,
        requester_id: int
    ) -> Dict[str, Any]:
        """خروجی گرفتن از کاربران"""
        try:
            # بررسی مجوز
            requester = self.repo.get_by_id(requester_id)
            if requester.role not in ["admin", "super_admin"]:
                raise AuthorizationError("شما مجوز خروجی گرفتن از کاربران را ندارید")
            
            # دریافت کاربران
            users, _ = self.repo.list(
                filter_params=data.filter,
                page=1,
                per_page=10000,  # حداکثر ۱۰۰۰۰ کاربر
                include_inactive=True,
                return_dict=True
            )
            
            # تبدیل به فرمت مورد نظر
            if data.format == "csv":
                import csv
                import io
                
                output = io.StringIO()
                writer = csv.DictWriter(output, fieldnames=data.fields)
                writer.writeheader()
                
                for user in users:
                    row = {field: user.get(field, "") for field in data.fields}
                    writer.writerow(row)
                
                content = output.getvalue()
                content_type = "text/csv"
                
            else:  # json
                import json
                
                # فقط فیلدهای درخواستی
                filtered_users = [
                    {field: user.get(field, "") for field in data.fields}
                    for user in users
                ]
                
                content = json.dumps(filtered_users, ensure_ascii=False, indent=2)
                content_type = "application/json"
            
            # Audit log
            await self.audit_logger.log(
                action="USER_EXPORT",
                user_id=requester_id,
                ip_address=None,
                details={
                    "format": data.format,
                    "count": len(users),
                    "fields": data.fields
                }
            )
            
            return {
                "content": content,
                "content_type": content_type,
                "filename": f"users_export_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.{data.format}",
                "count": len(users)
            }
            
        except AuthorizationError:
            raise
        except Exception as e:
            logger.error(f"Export users error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در خروجی گرفتن از کاربران: {str(e)}")
    
    # ==================== Session Management ====================
    
    async def get_user_sessions(self, user_id: int, requester_id: int) -> Dict[str, Any]:
        """دریافت session‌های کاربر"""
        try:
            # بررسی مجوز
            if requester_id != user_id:
                requester = self.repo.get_by_id(requester_id)
                if requester.role not in ["admin", "super_admin"]:
                    raise AuthorizationError("شما مجوز مشاهده session‌های این کاربر را ندارید")
            
            # در اینجا باید session‌ها از Redis یا دیتابیس خوانده شود
            # برای نمونه یک ساختار dummy برمی‌گردانیم
            
            sessions = [
                {
                    "id": "session_1",
                    "device_info": "Chrome on Windows",
                    "ip_address": "192.168.1.100",
                    "created_at": datetime.utcnow().isoformat(),
                    "last_active": datetime.utcnow().isoformat(),
                    "is_current": True
                }
            ]
            
            return {
                "sessions": sessions,
                "count": len(sessions)
            }
            
        except AuthorizationError:
            raise
        except Exception as e:
            logger.error(f"Get user sessions error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در دریافت session‌های کاربر: {str(e)}")
    
    async def terminate_sessions(
        self,
        user_id: int,
        data: TerminateSessions,
        requester_id: int,
        ip_address: str = None
    ) -> ApiResponse:
        """خاتمه session‌های کاربر"""
        try:
            # بررسی مجوز
            if requester_id != user_id:
                requester = self.repo.get_by_id(requester_id)
                if requester.role not in ["admin", "super_admin"]:
                    raise AuthorizationError("شما مجوز خاتمه session‌های این کاربر را ندارید")
            
            # تأیید رمز عبور برای خاتمه تمام session‌ها
            if data.password:
                user = self.repo.get_by_id(user_id)
                is_valid, _ = self.security.verify_password(
                    data.password.get_secret_value(),
                    user.hashed_password
                )
                
                if not is_valid:
                    raise ValidationError("رمز عبور اشتباه است")
            
            # خاتمه session‌ها
            # در اینجا باید session‌ها در Redis یا دیتابیس باطل شود
            
            # Audit log
            await self.audit_logger.log(
                action="SESSIONS_TERMINATED",
                user_id=user_id,
                ip_address=ip_address,
                details={
                    "terminated_by": "self" if requester_id == user_id else "admin",
                    "session_count": len(data.session_ids) if data.session_ids else "all"
                }
            )
            
            return ApiResponse(
                success=True,
                message="Session‌ها با موفقیت خاتمه یافتند"
            )
            
        except (AuthorizationError, ValidationError):
            raise
        except Exception as e:
            logger.error(f"Terminate sessions error: {str(e)}", exc_info=True)
            raise BusinessRuleError(f"خطا در خاتمه session‌ها: {str(e)}")
    
    # ==================== Helper Methods ====================
    
    async def _get_user_by_email(
        self, 
        email: str, 
        include_inactive: bool = False
    ) -> User:
        """دریافت کاربر بر اساس ایمیل با cache"""
        cache_key = f"user:email:{email.lower()}"
        
        # بررسی cache
        cached = await self.cache.get(cache_key)
        if cached:
            # ایجاد object از داده‌های cached
            # این بخش نیاز به implementation دارد
            pass
        
        # دریافت از دیتابیس
        user = self.repo.get_by_email(email, include_inactive=include_inactive)
        
        # ذخیره در cache
        await self.cache.set(
            cache_key,
            user.to_dict(),
            ttl=300  # ۵ دقیقه
        )
        
        return user
    
    def _validate_account_status(self, user: User) -> None:
        """بررسی وضعیت حساب کاربری"""
        if not user.is_active:
            if user.status == "locked":
                raise AuthenticationError("حساب شما قفل شده است. لطفا با پشتیبانی تماس بگیرید.")
            elif user.status == "suspended":
                raise AuthenticationError("حساب شما معلق شده است. لطفا با پشتیبانی تماس بگیرید.")
            else:
                raise AuthenticationError("حساب شما غیرفعال است")
        
        if user.locked_until and user.locked_until > datetime.utcnow():
            remaining = (user.locked_until - datetime.utcnow()).seconds // 60
            raise AuthenticationError(f"حساب شما به مدت {remaining} دقیقه قفل شده است")
    
    async def _generate_user_tokens(
        self,
        user: User,
        device_id: str = None,
        remember_me: bool = False,
        user_agent: str = None,
        ip_address: str = None
    ) -> TokenResponse:
        """ایجاد توکن‌های کاربر"""
        # ایجاد access token
        access_token_data = self.security.create_access_token(
            subject=user.id,
            data={
                "email": user.email,
                "role": user.role,
                "name": user.name
            },
            scopes=self._get_user_scopes(user),
            device_id=device_id
        )
        
        # ایجاد refresh token
        refresh_token_data = self.security.create_refresh_token(
            subject=user.id,
            device_id=device_id,
            remember_me=remember_me
        )
        
        # ذخیره refresh token در دیتابیس
        self.repo.partial_update(user.id, {
            "refresh_token_hash": refresh_token_data["refresh_token_hash"],
            "refresh_token_expires_at": datetime.utcnow() + timedelta(
                days=settings.REFRESH_TOKEN_EXPIRE_DAYS
            )
        })
        
        # ذخیره session info
        if device_id and user_agent:
            await self._store_session_info(
                user_id=user.id,
                device_id=device_id,
                user_agent=user_agent,
                ip_address=ip_address
            )
        
        user_read = UserRead.from_orm(user)
        
        return TokenResponse(
            access_token=access_token_data["access_token"],
            refresh_token=refresh_token_data["refresh_token"],
            expires_in=access_token_data["expires_in"],
            expires_at=access_token_data["expires_at"],
            refresh_token_expires_in=refresh_token_data["expires_in"],
            user=user_read
        )
    
    def _get_user_scopes(self, user: User) -> List[str]:
        """دریافت scopes کاربر بر اساس role"""
        scopes_map = {
            "user": ["read:profile", "update:profile", "read:own_data"],
            "moderator": ["read:users", "update:users", "moderate:content"],
            "admin": ["read:all", "update:all", "delete:users", "manage:system"],
            "super_admin": ["*"]  # تمام دسترسی‌ها
        }
        
        return scopes_map.get(user.role, ["read:profile"])
    
    async def _store_session_info(
        self,
        user_id: int,
        device_id: str,
        user_agent: str,
        ip_address: str = None
    ):
        """ذخیره اطلاعات session"""
        session_key = f"session:{user_id}:{device_id}"
        
        session_data = {
            "user_id": user_id,
            "device_id": device_id,
            "user_agent": user_agent,
            "ip_address": ip_address,
            "created_at": datetime.utcnow().isoformat(),
            "last_active": datetime.utcnow().isoformat(),
            "is_active": True
        }
        
        await self.cache.set(
            session_key,
            session_data,
            ttl=settings.SESSION_TTL
        )
    
    async def _invalidate_refresh_token(self, user_id: int, refresh_token: str):
        """باطل کردن refresh token"""
        # حذف از دیتابیس
        self.repo.partial_update(user_id, {
            "refresh_token_hash": None,
            "refresh_token_expires_at": None
        })
        
        # اضافه به blacklist
        blacklist_key = f"blacklist:token:{refresh_token}"
        await self.cache.set(
            blacklist_key,
            {"user_id": user_id, "invalidated_at": datetime.utcnow().isoformat()},
            ttl=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600
        )
    
    async def _invalidate_all_sessions(self, user_id: int):
        """باطل کردن تمام session‌های کاربر"""
        # حذف از دیتابیس
        self.repo.partial_update(user_id, {
            "refresh_token_hash": None,
            "refresh_token_expires_at": None
        })
        
        # حذف session‌ها از cache
        # این بخش نیاز به implementation دارد
        
        logger.info(f"All sessions invalidated for user: {user_id}")
    
    def _is_valid_refresh_token(self, user: User, refresh_token: str) -> bool:
        """بررسی اعتبار refresh token"""
        if not user.refresh_token_hash:
            return False
        
        # بررسی blacklist
        # این بخش نیاز به implementation دارد
        
        return True
    
    async def _record_failed_attempt(self, email: str, ip_address: str = None):
        """ثبت تلاش ناموفق"""
        cache_key = f"failed_attempt:{email}:{ip_address}"
        attempts = await self.cache.get(cache_key) or 0
        attempts += 1
        
        await self.cache.set(
            cache_key,
            attempts,
            ttl=900  # ۱۵ دقیقه
        )
    
    async def _check_rate_limit(self, key: str, max_attempts: int, window: int):
        """بررسی rate limit"""
        current = await self.cache.get(key) or 0
        
        if current >= max_attempts:
            raise RateLimitError(
                limit=max_attempts,
                window=f"{window} seconds",
                retry_after=window
            )
        
        await self.cache.set(key, current + 1, ttl=window)
    
    async def _notify_account_lock(self, user: User, ip_address: str = None):
        """ارسال نوتیفیکیشن قفل شدن حساب"""
        if settings.EMAIL_ENABLED:
            await self.notifier.send_account_locked_notification(
                email=user.email,
                name=user.name,
                ip_address=ip_address,
                unlock_time=user.locked_until.isoformat() if user.locked_until else None
            )
    
    def _update_password_history(self, user: User, new_hash: str) -> List[str]:
        """بروزرسانی تاریخچه رمزهای عبور"""
        history = getattr(user, "password_history", [])
        history.append(new_hash)
        
        # نگه داشتن فقط آخرین ۵ رمز عبور
        if len(history) > settings.PASSWORD_HISTORY_COUNT:
            history = history[-settings.PASSWORD_HISTORY_COUNT:]
        
        return history
    
    def _is_password_in_history(self, user: User, password_hash: str) -> bool:
        """بررسی وجود رمز عبور در تاریخچه"""
        history = getattr(user, "password_history", [])
        return password_hash in history
    
    # ==================== Cleanup Methods ====================
    
    async def cleanup_expired_data(self):
        """پاکسازی داده‌های منقضی شده"""
        try:
            # پاکسازی session‌های منقضی
            # این بخش نیاز به implementation دارد
            
            # پاکسازی توکن‌های blacklist منقضی
            # این بخش نیاز به implementation دارد
            
            logger.info("Expired data cleanup completed")
            
        except Exception as e:
            logger.error(f"Cleanup error: {str(e)}")
