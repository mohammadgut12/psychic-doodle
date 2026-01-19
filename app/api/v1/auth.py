from typing import List, Optional, Dict, Any
from fastapi import (
    APIRouter, 
    Depends, 
    HTTPException, 
    status, 
    Query, 
    Path, 
    Body,
    Header,
    Request,
    Response,
    BackgroundTasks,
    Security
)
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlmodel import Session
import logging

from core.db import get_session, get_async_session
from core.schemas.user import (
    # Authentication
    UserLogin,
    UserLogin2FA,
    TokenResponse,
    RefreshTokenRequest,
    ApiResponse,
    ErrorResponse,
    
    # Registration
    UserCreate,
    UserRead,
    UserPublic,
    UserMinimal,
    
    # Password Management
    UserChangePassword,
    UserResetPasswordRequest,
    UserResetPassword,
    
    # User Management
    UserUpdate,
    UserFilter,
    UserListResponse,
    UserStatsResponse,
    
    # Verification
    EmailVerification,
    PhoneVerification,
    
    # 2FA
    TwoFactorSetupRequest,
    TwoFactorVerify,
    TwoFactorDisable,
    TwoFactorSetupResponse,
    
    # Bulk Operations
    BulkUserCreate,
    
    # Session Management
    UserSessionsResponse,
    TerminateSessions,
    
    # Export/Import
    UserExportRequest,
    
    # Events
    UserEvent,
    
    # Utility
    PaginationParams
)
from services.user_service import UserService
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
    RateLimitError
)
from core.security import SecurityManager, verify_token
from core.middleware import RateLimiter
from core.dependencies import (
    get_current_user,
    get_current_active_user,
    get_current_admin_user,
    get_current_super_admin
)
from core.utils import (
    create_success_response,
    create_error_response,
    pagination_params,
    get_client_info
)

# Setup logging
logger = logging.getLogger(__name__)

# Security scheme
security_scheme = HTTPBearer(
    description="JWT Token",
    auto_error=False
)

# Rate limiting
rate_limiter = RateLimiter(
    requests_per_minute=60,
    burst_limit=10
)

# Create routers
auth_router = APIRouter(prefix="/auth", tags=["Authentication"])
users_router = APIRouter(prefix="/users", tags=["Users"])
admin_router = APIRouter(prefix="/admin/users", tags=["Admin - Users"])
public_router = APIRouter(prefix="/public/users", tags=["Public - Users"])


# ==================== Dependency Functions ====================

def get_user_service(session: Session = Depends(get_session)) -> UserService:
    """Dependency برای UserService"""
    return UserService(session)


async def get_user_service_async(session: Session = Depends(get_async_session)) -> UserService:
    """Dependency async برای UserService"""
    return UserService(session)


def get_security_manager() -> SecurityManager:
    """Dependency برای SecurityManager"""
    return SecurityManager()


async def get_current_user_id(
    credentials: HTTPAuthorizationCredentials = Security(security_scheme),
    security: SecurityManager = Depends(get_security_manager)
) -> int:
    """دریافت user_id از توکن برای استفاده در dependencies"""
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials missing"
        )
    
    try:
        payload = security.verify_token(
            credentials.credentials,
            expected_type="access"
        )
        return int(payload.get("sub"))
    except (ExpiredTokenError, InvalidTokenError) as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e)
        )


# ==================== Authentication Routes ====================

@auth_router.post(
    "/register",
    response_model=ApiResponse,
    status_code=status.HTTP_201_CREATED,
    summary="ثبت‌نام کاربر جدید",
    description="""
    ثبت‌نام کاربر جدید در سیستم.
    
    **اعتبارسنجی‌ها**:
    - ایمیل باید یکتا باشد
    - شماره تلفن باید یکتا باشد
    - رمز عبور باید قوی باشد (حداقل ۸ کاراکتر، حروف بزرگ/کوچک، اعداد، کاراکتر خاص)
    - پذیرش قوانین و مقررات الزامی است
    
    **پاسخ موفق**:
    - ایمیل تأیید ارسال می‌شود
    - توکن تأیید در پاسخ بازگردانده می‌شود (در محیط development)
    """,
    responses={
        201: {"description": "ثبت‌نام موفقیت‌آمیز"},
        400: {"description": "داده‌های نامعتبر"},
        409: {"description": "ایمیل یا تلفن تکراری"},
        429: {"description": "محدودیت درخواست"}
    }
)
@rate_limiter.limit("5 per hour")
async def register(
    request: Request,
    data: UserCreate,
    background_tasks: BackgroundTasks,
    service: UserService = Depends(get_user_service_async)
):
    """ثبت‌نام کاربر جدید"""
    try:
        # دریافت اطلاعات کلاینت
        client_info = get_client_info(request)
        
        # ثبت‌نام
        result = await service.register_user(
            data=data,
            ip_address=client_info["ip_address"]
        )
        
        # لاگ در background
        background_tasks.add_task(
            logger.info,
            f"New user registration: {data.email} from {client_info['ip_address']}"
        )
        
        return result
        
    except ConflictError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=create_error_response(
                error="REGISTRATION_CONFLICT",
                details={
                    "message": e.message,
                    "field": e.field,
                    "value": e.value
                }
            )
        )
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except RateLimitError as e:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=create_error_response(
                error="RATE_LIMIT_EXCEEDED",
                details={
                    "message": "تعداد درخواست‌های شما بیش از حد مجاز است",
                    "retry_after": e.retry_after
                }
            ),
            headers={"Retry-After": str(e.retry_after)}
        )
    except Exception as e:
        logger.error(f"Registration error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@auth_router.post(
    "/login",
    response_model=TokenResponse,
    summary="ورود به سیستم",
    description="""
    ورود کاربر به سیستم با ایمیل و رمز عبور.
    
    **اعتبارسنجی‌ها**:
    - ایمیل باید ثبت‌نام شده باشد
    - رمز عبور باید صحیح باشد
    - حساب باید فعال باشد
    - ایمیل باید تأیید شده باشد (اگر تنظیمات سیستم الزام کند)
    
    **امنیت**:
    - محدودیت تلاش ناموفق (۵ بار)
    - قفل شدن حساب پس از تلاش‌های ناموفق
    - Rate limiting
    """,
    responses={
        200: {"description": "ورود موفقیت‌آمیز"},
        400: {"description": "داده‌های نامعتبر"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "حساب غیرفعال یا قفل شده"},
        429: {"description": "محدودیت درخواست"}
    }
)
@rate_limiter.limit("10 per minute")
async def login(
    request: Request,
    data: UserLogin,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    x_device_id: Optional[str] = Header(None, alias="X-Device-ID"),
    service: UserService = Depends(get_user_service_async)
):
    """ورود کاربر"""
    try:
        # دریافت اطلاعات کلاینت
        client_info = get_client_info(request)
        
        # احراز هویت
        result = await service.authenticate_user(
            data=data,
            ip_address=client_info["ip_address"],
            user_agent=user_agent,
            device_id=x_device_id
        )
        
        # تنظیم cookie در production
        response = Response()
        if settings.ENVIRONMENT == "production":
            response.set_cookie(
                key="refresh_token",
                value=result.refresh_token,
                httponly=True,
                secure=True,
                samesite="strict",
                max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600
            )
        
        # اضافه کردن توکن به پاسخ
        response.body = result.json()
        
        return response
        
    except AuthenticationError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=create_error_response(
                error="AUTHENTICATION_FAILED",
                details={"message": str(e)}
            )
        )
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except RateLimitError as e:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=create_error_response(
                error="RATE_LIMIT_EXCEEDED",
                details={
                    "message": "تعداد درخواست‌های شما بیش از حد مجاز است",
                    "retry_after": e.retry_after
                }
            ),
            headers={"Retry-After": str(e.retry_after)}
        )
    except Exception as e:
        logger.error(f"Login error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@auth_router.post(
    "/login/2fa",
    response_model=TokenResponse,
    summary="ورود با کد دو مرحله‌ای",
    description="""
    تکمیل فرآیند ورود با کد احراز هویت دو مرحله‌ای.
    
    **پیش‌نیاز**:
    - کاربر باید ۲FA را فعال کرده باشد
    - باید ابتدا با ایمیل/رمز عبور وارد شده باشد
    
    **نکات**:
    - کد TOTP از برنامه‌هایی مانند Google Authenticator
    - backup codes در صورت از دست دادن دسترسی
    """,
    responses={
        200: {"description": "ورود موفقیت‌آمیز"},
        400: {"description": "داده‌های نامعتبر"},
        401: {"description": "کد نامعتبر"},
        403: {"description": "۲FA فعال نیست"}
    }
)
async def login_2fa(
    request: Request,
    data: UserLogin2FA,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    x_device_id: Optional[str] = Header(None, alias="X-Device-ID"),
    service: UserService = Depends(get_user_service_async)
):
    """ورود با کد دو مرحله‌ای"""
    try:
        client_info = get_client_info(request)
        
        result = await service.authenticate_with_2fa(
            email=data.email,
            totp_code=data.totp_code,
            device_id=x_device_id,
            ip_address=client_info["ip_address"],
            user_agent=user_agent
        )
        
        return result
        
    except AuthenticationError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=create_error_response(
                error="2FA_AUTHENTICATION_FAILED",
                details={"message": str(e)}
            )
        )
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"2FA login error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@auth_router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="تجدید توکن دسترسی",
    description="""
    تجدید access token با استفاده از refresh token.
    
    **امنیت**:
    - Refresh token rotation
    - بررسی blacklist
    - اعتبارسنجی device fingerprint
    
    **نکات**:
    - Refresh token یکبار مصرف است
    - پس از استفاده، refresh token جدید صادر می‌شود
    """,
    responses={
        200: {"description": "توکن‌های جدید صادر شد"},
        401: {"description": "توکن نامعتبر یا منقضی شده"}
    }
)
async def refresh_token(
    request: Request,
    data: RefreshTokenRequest,
    service: UserService = Depends(get_user_service_async)
):
    """تجدید access token"""
    try:
        client_info = get_client_info(request)
        
        result = await service.refresh_token(
            data=data,
            ip_address=client_info["ip_address"]
        )
        
        return result
        
    except (ExpiredTokenError, InvalidTokenError) as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=create_error_response(
                error="TOKEN_INVALID",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Token refresh error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@auth_router.post(
    "/logout",
    response_model=ApiResponse,
    summary="خروج از سیستم",
    description="""
    خروج کاربر و باطل کردن توکن‌ها.
    
    **گزینه‌ها**:
    - خروج از session فعلی
    - خروج از تمام session‌ها (تمام دستگاه‌ها)
    
    **امنیت**:
    - توکن‌ها به blacklist اضافه می‌شوند
    - session‌ها از cache پاک می‌شوند
    """,
    responses={
        200: {"description": "خروج موفقیت‌آمیز"},
        401: {"description": "احراز هویت ناموفق"}
    }
)
async def logout(
    request: Request,
    background_tasks: BackgroundTasks,
    all_sessions: bool = Query(False, description="خروج از تمام دستگاه‌ها"),
    refresh_token: Optional[str] = Query(None, description="Refresh token خاص"),
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """خروج کاربر"""
    try:
        client_info = get_client_info(request)
        
        result = await service.logout(
            user_id=user_id,
            refresh_token=refresh_token,
            all_sessions=all_sessions,
            ip_address=client_info["ip_address"]
        )
        
        # پاکسازی cache در background
        background_tasks.add_task(
            service.clear_user_cache,
            user_id
        )
        
        return result
        
    except Exception as e:
        logger.error(f"Logout error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== Password Management Routes ====================

@auth_router.post(
    "/password/change",
    response_model=ApiResponse,
    summary="تغییر رمز عبور",
    description="""
    تغییر رمز عبور کاربر جاری.
    
    **اعتبارسنجی‌ها**:
    - رمز عبور فعلی باید صحیح باشد
    - رمز عبور جدید باید قوی باشد
    - رمز عبور جدید نباید در تاریخچه باشد
    """,
    responses={
        200: {"description": "رمز عبور با موفقیت تغییر یافت"},
        400: {"description": "داده‌های نامعتبر"},
        401: {"description": "احراز هویت ناموفق"}
    }
)
async def change_password(
    request: Request,
    data: UserChangePassword,
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """تغییر رمز عبور"""
    try:
        client_info = get_client_info(request)
        
        result = await service.change_password(
            user_id=user_id,
            data=data,
            requester_id=user_id,
            ip_address=client_info["ip_address"]
        )
        
        return result
        
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except AuthenticationError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=create_error_response(
                error="AUTHENTICATION_FAILED",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Change password error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@auth_router.post(
    "/password/reset/request",
    response_model=ApiResponse,
    summary="درخواست بازنشانی رمز عبور",
    description="""
    درخواست بازنشانی رمز عبور فراموش شده.
    
    **جریان کار**:
    1. کاربر ایمیل خود را وارد می‌کند
    2. ایمیل بازنشانی ارسال می‌شود
    3. کاربر روی لینک کلیک می‌کند
    4. رمز عبور جدید وارد می‌کند
    
    **امنیت**:
    - Rate limiting برای جلوگیری از spam
    - توکن با تاریخ انقضا
    - عدم افشای وجود ایمیل
    """,
    responses={
        200: {"description": "ایمیل بازنشانی ارسال شد"},
        429: {"description": "محدودیت درخواست"}
    }
)
@rate_limiter.limit("3 per hour")
async def request_password_reset(
    request: Request,
    data: UserResetPasswordRequest,
    background_tasks: BackgroundTasks,
    service: UserService = Depends(get_user_service_async)
):
    """درخواست بازنشانی رمز عبور"""
    try:
        client_info = get_client_info(request)
        
        result = await service.request_password_reset(
            data=data,
            ip_address=client_info["ip_address"]
        )
        
        # لاگ در background
        background_tasks.add_task(
            logger.info,
            f"Password reset requested for email: {data.email} from {client_info['ip_address']}"
        )
        
        return result
        
    except RateLimitError as e:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=create_error_response(
                error="RATE_LIMIT_EXCEEDED",
                details={
                    "message": "تعداد درخواست‌های شما بیش از حد مجاز است",
                    "retry_after": e.retry_after
                }
            ),
            headers={"Retry-After": str(e.retry_after)}
        )
    except Exception as e:
        logger.error(f"Password reset request error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@auth_router.post(
    "/password/reset",
    response_model=ApiResponse,
    summary="بازنشانی رمز عبور",
    description="""
    بازنشانی رمز عبور با استفاده از توکن.
    
    **اعتبارسنجی‌ها**:
    - توکن باید معتبر باشد
    - توکن نباید منقضی شده باشد
    - رمز عبور جدید باید قوی باشد
    - رمز عبور جدید نباید در تاریخچه باشد
    """,
    responses={
        200: {"description": "رمز عبور با موفقیت بازنشانی شد"},
        400: {"description": "توکن نامعتبر یا منقضی شده"},
        401: {"description": "حساب غیرفعال"}
    }
)
async def reset_password(
    request: Request,
    data: UserResetPassword,
    service: UserService = Depends(get_user_service_async)
):
    """بازنشانی رمز عبور"""
    try:
        client_info = get_client_info(request)
        
        result = await service.reset_password(
            data=data,
            ip_address=client_info["ip_address"]
        )
        
        return result
        
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except BusinessRuleError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="BUSINESS_RULE_VIOLATION",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Reset password error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== Verification Routes ====================

@auth_router.post(
    "/verify/email",
    response_model=ApiResponse,
    summary="تأیید ایمیل",
    description="""
    تأیید ایمیل کاربر با استفاده از توکن.
    
    **نکات**:
    - توکن از طریق ایمیل ارسال می‌شود
    - توکن تاریخ انقضا دارد (معمولاً ۳ روز)
    - پس از تأیید، ایمیل خوش‌آمدگویی ارسال می‌شود
    """,
    responses={
        200: {"description": "ایمیل با موفقیت تأیید شد"},
        400: {"description": "توکن نامعتبر یا منقضی شده"},
        409: {"description": "ایمیل قبلاً تأیید شده است"}
    }
)
async def verify_email(
    request: Request,
    data: EmailVerification,
    background_tasks: BackgroundTasks,
    service: UserService = Depends(get_user_service_async)
):
    """تأیید ایمیل"""
    try:
        client_info = get_client_info(request)
        
        result = await service.verify_email(
            token=data.token,
            ip_address=client_info["ip_address"]
        )
        
        # ارسال ایمیل خوش‌آمدگویی در background
        background_tasks.add_task(
            service.send_welcome_email,
            token=data.token
        )
        
        return result
        
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except BusinessRuleError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=create_error_response(
                error="BUSINESS_RULE_VIOLATION",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Email verification error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@auth_router.post(
    "/verify/phone",
    response_model=ApiResponse,
    summary="تأیید شماره تلفن",
    description="""
    تأیید شماره تلفن با استفاده از کد SMS.
    
    **جریان کار**:
    1. کاربر شماره تلفن را وارد می‌کند
    2. کد ۶ رقمی از طریق SMS ارسال می‌شود
    3. کاربر کد را وارد می‌کند
    4. شماره تلفن تأیید می‌شود
    
    **امنیت**:
    - کد ۶ رقمی با تاریخ انقضا
    - محدودیت تعداد تلاش
    - Rate limiting
    """,
    responses={
        200: {"description": "شماره تلفن با موفقیت تأیید شد"},
        400: {"description": "کد نامعتبر یا منقضی شده"},
        429: {"description": "محدودیت درخواست"}
    }
)
@rate_limiter.limit("5 per hour")
async def verify_phone(
    request: Request,
    data: PhoneVerification,
    service: UserService = Depends(get_user_service_async)
):
    """تأیید شماره تلفن"""
    try:
        client_info = get_client_info(request)
        
        result = await service.verify_phone(
            phone=data.phone,
            code=data.code,
            ip_address=client_info["ip_address"]
        )
        
        return result
        
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except RateLimitError as e:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=create_error_response(
                error="RATE_LIMIT_EXCEEDED",
                details={
                    "message": "تعداد درخواست‌های شما بیش از حد مجاز است",
                    "retry_after": e.retry_after
                }
            ),
            headers={"Retry-After": str(e.retry_after)}
        )
    except Exception as e:
        logger.error(f"Phone verification error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== Two-Factor Authentication Routes ====================

@auth_router.post(
    "/2fa/setup",
    response_model=TwoFactorSetupResponse,
    summary="فعال‌سازی احراز هویت دو مرحله‌ای",
    description="""
    شروع فرآیند فعال‌سازی ۲FA.
    
    **جریان کار**:
    1. کاربر درخواست فعال‌سازی می‌دهد
    2. secret و QR code تولید می‌شود
    3. کاربر با برنامه authenticator اسکن می‌کند
    4. کد تأیید وارد می‌شود
    5. backup codes نمایش داده می‌شوند
    
    **نکات**:
    - Backup codes باید ذخیره شوند
    - QR code فقط یکبار نمایش داده می‌شود
    - فرآیند ۱۰ دقیقه اعتبار دارد
    """,
    responses={
        200: {"description": "داده‌های فعال‌سازی تولید شد"},
        400: {"description": "۲FA قبلاً فعال شده است"},
        401: {"description": "رمز عبور اشتباه است"}
    }
)
async def setup_2fa(
    request: Request,
    data: TwoFactorSetupRequest,
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """فعال‌سازی ۲FA"""
    try:
        client_info = get_client_info(request)
        
        result = await service.setup_2fa(
            user_id=user_id,
            data=data,
            ip_address=client_info["ip_address"]
        )
        
        return result
        
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except BusinessRuleError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="BUSINESS_RULE_VIOLATION",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"2FA setup error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@auth_router.post(
    "/2fa/verify",
    response_model=ApiResponse,
    summary="تأیید فعال‌سازی ۲FA",
    description="""
    تکمیل فرآیند فعال‌سازی ۲FA با وارد کردن کد.
    
    **اعتبارسنجی‌ها**:
    - کد باید معتبر باشد
    - فرآیند فعال‌سازی نباید منقضی شده باشد
    - backup codes نمایش داده می‌شوند
    """,
    responses={
        200: {"description": "۲FA با موفقیت فعال شد"},
        400: {"description": "کد نامعتبر یا فرآیند منقضی شده"}
    }
)
async def verify_2fa_setup(
    request: Request,
    data: TwoFactorVerify,
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """تأیید فعال‌سازی ۲FA"""
    try:
        client_info = get_client_info(request)
        
        result = await service.verify_2fa_setup(
            user_id=user_id,
            data=data,
            ip_address=client_info["ip_address"]
        )
        
        return result
        
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"2FA verify setup error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@auth_router.post(
    "/2fa/disable",
    response_model=ApiResponse,
    summary="غیرفعال‌سازی احراز هویت دو مرحله‌ای",
    description="""
    غیرفعال کردن ۲FA برای حساب کاربری.
    
    **امنیت**:
    - نیاز به تأیید رمز عبور
    - ارسال نوتیفیکیشن به ایمیل
    - audit log
    """,
    responses={
        200: {"description": "۲FA با موفقیت غیرفعال شد"},
        400: {"description": "۲FA فعال نیست یا رمز عبور اشتباه است"},
        401: {"description": "احراز هویت ناموفق"}
    }
)
async def disable_2fa(
    request: Request,
    data: TwoFactorDisable,
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """غیرفعال‌سازی ۲FA"""
    try:
        client_info = get_client_info(request)
        
        result = await service.disable_2fa(
            user_id=user_id,
            data=data,
            ip_address=client_info["ip_address"]
        )
        
        return result
        
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except BusinessRuleError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="BUSINESS_RULE_VIOLATION",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"2FA disable error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== User Profile Routes ====================

@users_router.get(
    "/me",
    response_model=UserRead,
    summary="دریافت اطلاعات کاربر جاری",
    description="""
    دریافت اطلاعات کامل کاربر جاری.
    
    **داده‌های بازگشتی**:
    - اطلاعات پایه (نام، ایمیل، تلفن)
    - تنظیمات حساب
    - تاریخ‌ها (ایجاد، آخرین ورود، ...)
    - metadata
    """,
    responses={
        200: {"description": "اطلاعات کاربر بازگردانده شد"},
        401: {"description": "احراز هویت ناموفق"}
    }
)
async def get_current_user_profile(
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """دریافت پروفایل کاربر جاری"""
    try:
        user = await service.get_user_profile(
            user_id=user_id,
            requester_id=user_id
        )
        return user
    except Exception as e:
        logger.error(f"Get current user profile error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@users_router.put(
    "/me",
    response_model=UserRead,
    summary="به‌روزرسانی پروفایل کاربر جاری",
    description="""
    به‌روزرسانی اطلاعات پروفایل کاربر جاری.
    
    **محدودیت‌ها**:
    - کاربران نمی‌
