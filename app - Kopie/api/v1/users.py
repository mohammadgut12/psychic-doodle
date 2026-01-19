from typing import List, Optional, Dict, Any
from fastapi import (
    APIRouter, 
    Depends, 
    HTTPException, 
    status, 
    Query, 
    Path, 
    Body,
    Request,
    Response,
    BackgroundTasks,
    Security,
    File,
    UploadFile,
    Form
)
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlmodel import Session
import logging
from datetime import datetime

from core.db import get_session, get_async_session
from core.schemas.user import (
    # User Management
    UserCreate,
    UserUpdate,
    UserRead,
    UserPublic,
    UserMinimal,
    UserProfileUpdate,
    
    # Listing & Filtering
    UserFilter,
    UserListResponse,
    UserStatsResponse,
    
    # Responses
    ApiResponse,
    ErrorResponse,
    
    # Bulk Operations
    BulkUserCreate,
    
    # Export/Import
    UserExportRequest,
    
    # Session Management
    UserSessionsResponse,
    TerminateSessions,
    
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
    RateLimitError
)
from core.security import SecurityManager
from core.middleware import RateLimiter
from core.dependencies import (
    get_current_user,
    get_current_active_user,
    get_current_admin_user,
    get_current_super_admin,
    get_current_user_id
)
from core.utils import (
    create_success_response,
    create_error_response,
    pagination_params,
    get_client_info,
    validate_file_type,
    validate_file_size
)
from core.config import settings

# Setup logging
logger = logging.getLogger(__name__)

# Security scheme
security_scheme = HTTPBearer(
    description="JWT Token",
    auto_error=False
)

# Rate limiting
rate_limiter = RateLimiter(
    requests_per_minute=100,
    burst_limit=20
)

# Create routers
users_router = APIRouter(prefix="/users", tags=["Users"])
admin_users_router = APIRouter(prefix="/admin/users", tags=["Admin - Users"])
public_users_router = APIRouter(prefix="/public/users", tags=["Public - Users"])


# ==================== Dependency Functions ====================

def get_user_service(session: Session = Depends(get_session)) -> UserService:
    """Dependency برای UserService"""
    return UserService(session)


async def get_user_service_async(session: Session = Depends(get_async_session)) -> UserService:
    """Dependency async برای UserService"""
    return UserService(session)


# ==================== Public User Routes ====================

@public_users_router.get(
    "/{user_id}",
    response_model=UserPublic,
    summary="دریافت اطلاعات عمومی کاربر",
    description="""
    دریافت اطلاعات عمومی یک کاربر برای نمایش به سایر کاربران.
    
    **داده‌های بازگشتی**:
    - نام کاربر
    - آواتار
    - بیوگرافی
    - نقش
    - تاریخ عضویت
    
    **نکات**:
    - اطلاعات حساس (ایمیل، تلفن، ...) نمایش داده نمی‌شود
    - فقط کاربران فعال نمایش داده می‌شوند
    """,
    responses={
        200: {"description": "اطلاعات کاربر بازگردانده شد"},
        404: {"description": "کاربر یافت نشد یا غیرفعال است"}
    }
)
async def get_public_user_profile(
    user_id: int = Path(..., description="شناسه کاربر", ge=1),
    service: UserService = Depends(get_user_service_async)
):
    """دریافت پروفایل عمومی کاربر"""
    try:
        user = await service.get_user_profile(
            user_id=user_id,
            requester_id=None  # بدون احراز هویت
        )
        return user
        
    except NotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=create_error_response(
                error="USER_NOT_FOUND",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Get public user profile error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== User Profile Routes (Authenticated) ====================

@users_router.get(
    "/me",
    response_model=UserRead,
    summary="دریافت پروفایل کاربر جاری",
    description="""
    دریافت اطلاعات کامل کاربر جاری.
    
    **داده‌های بازگشتی**:
    - اطلاعات شخصی
    - تنظیمات حساب
    - تاریخ‌های مهم
    - آمار و metadata
    
    **امنیت**:
    - فقط کاربر جاری می‌تواند اطلاعات کامل خود را ببیند
    - توکن معتبر الزامی است
    """,
    responses={
        200: {"description": "اطلاعات کاربر بازگردانده شد"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"}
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
        
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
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
    
    **قابلیت‌ها**:
    - به‌روزرسانی نام، بیوگرافی، تنظیمات
    - تغییر آواتار
    - به‌روزرسانی تنظیمات نوتیفیکیشن
    - تغییر منطقه زمانی و زبان
    
    **محدودیت‌ها**:
    - تغییر ایمیل نیاز به تأیید مجدد دارد
    - تغییر تلفن نیاز به تأیید مجدد دارد
    - تغییر نقش فقط توسط ادمین امکان‌پذیر است
    """,
    responses={
        200: {"description": "پروفایل با موفقیت به‌روزرسانی شد"},
        400: {"description": "داده‌های نامعتبر"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"},
        409: {"description": "تعارض داده"}
    }
)
async def update_current_user_profile(
    request: Request,
    data: UserUpdate,
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """به‌روزرسانی پروفایل کاربر جاری"""
    try:
        client_info = get_client_info(request)
        
        user = await service.update_user_profile(
            user_id=user_id,
            data=data,
            requester_id=user_id,
            ip_address=client_info["ip_address"]
        )
        
        return user
        
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except ConflictError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=create_error_response(
                error="CONFLICT_ERROR",
                details={
                    "message": e.message,
                    "field": e.field,
                    "value": e.value
                }
            )
        )
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Update user profile error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@users_router.patch(
    "/me",
    response_model=UserRead,
    summary="به‌روزرسانی جزئی پروفایل",
    description="""
    به‌روزرسانی جزئی پروفایل کاربر جاری.
    
    **تفاوت با PUT**:
    - فقط فیلدهای ارسال شده آپدیت می‌شوند
    - نیازی به ارسال تمام فیلدها نیست
    - برای به‌روزرسانی‌های کوچک مناسب است
    """,
    responses={
        200: {"description": "پروفایل با موفقیت به‌روزرسانی شد"},
        400: {"description": "داده‌های نامعتبر"},
        401: {"description": "احراز هویت ناموفق"}
    }
)
async def partial_update_current_user_profile(
    request: Request,
    data: UserProfileUpdate,
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """به‌روزرسانی جزئی پروفایل"""
    try:
        client_info = get_client_info(request)
        
        # تبدیل UserProfileUpdate به UserUpdate
        update_data = data.model_dump(exclude_unset=True, exclude_none=True)
        user_update = UserUpdate(**update_data)
        
        user = await service.update_user_profile(
            user_id=user_id,
            data=user_update,
            requester_id=user_id,
            ip_address=client_info["ip_address"]
        )
        
        return user
        
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Partial update user profile error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@users_router.post(
    "/me/avatar",
    response_model=ApiResponse,
    summary="آپلود آواتار",
    description="""
    آپلود تصویر آواتار برای کاربر جاری.
    
    **محدودیت‌ها**:
    - فرمت‌های مجاز: JPG, PNG, GIF
    - حداکثر حجم: ۵ مگابایت
    - ابعاد توصیه شده: ۴۰۰x۴۰۰ پیکسل
    
    **پردازش**:
    - تصویر به اندازه مناسب resize می‌شود
    - thumbnail ایجاد می‌شود
    - در CDN یا storage ذخیره می‌شود
    """,
    responses={
        200: {"description": "آواتار با موفقیت آپلود شد"},
        400: {"description": "فایل نامعتبر یا حجم زیاد"},
        401: {"description": "احراز هویت ناموفق"},
        413: {"description": "حجم فایل بیش از حد مجاز"}
    }
)
async def upload_avatar(
    request: Request,
    file: UploadFile = File(..., description="فایل تصویر آواتار"),
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """آپلود آواتار"""
    try:
        # اعتبارسنجی فایل
        validate_file_type(file, ["image/jpeg", "image/png", "image/gif"])
        validate_file_size(file, max_size=5 * 1024 * 1024)  # 5MB
        
        client_info = get_client_info(request)
        
        # خواندن محتوای فایل
        contents = await file.read()
        
        # آپلود به storage (مثلاً AWS S3, Cloudinary, etc.)
        # این بخش نیاز به implementation دارد
        avatar_url = await service.upload_avatar(
            user_id=user_id,
            file_content=contents,
            filename=file.filename,
            content_type=file.content_type
        )
        
        # به‌روزرسانی پروفایل
        await service.update_user_profile(
            user_id=user_id,
            data=UserUpdate(avatar_url=avatar_url),
            requester_id=user_id,
            ip_address=client_info["ip_address"]
        )
        
        return ApiResponse(
            success=True,
            message="آواتار با موفقیت آپلود شد",
            data={"avatar_url": avatar_url}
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
        logger.error(f"Upload avatar error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@users_router.delete(
    "/me/avatar",
    response_model=ApiResponse,
    summary="حذف آواتار",
    description="""
    حذف آواتار کاربر جاری و بازگشت به آواتار پیش‌فرض.
    """,
    responses={
        200: {"description": "آواتار با موفقیت حذف شد"},
        401: {"description": "احراز هویت ناموفق"}
    }
)
async def delete_avatar(
    request: Request,
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """حذف آواتار"""
    try:
        client_info = get_client_info(request)
        
        # حذف از storage
        await service.delete_avatar(user_id)
        
        # به‌روزرسانی پروفایل
        await service.update_user_profile(
            user_id=user_id,
            data=UserUpdate(avatar_url=None),
            requester_id=user_id,
            ip_address=client_info["ip_address"]
        )
        
        return ApiResponse(
            success=True,
            message="آواتار با موفقیت حذف شد"
        )
        
    except Exception as e:
        logger.error(f"Delete avatar error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@users_router.delete(
    "/me",
    response_model=ApiResponse,
    summary="حذف حساب کاربری",
    description="""
    حذف حساب کاربری کاربر جاری (soft delete).
    
    **تأثیرات**:
    - حساب غیرفعال می‌شود
    - session‌ها باطل می‌شوند
    - اطلاعات شخصی anonymize می‌شود
    - امکان بازیابی وجود دارد (تا ۳۰ روز)
    
    **نکات**:
    - عملیات غیرقابل بازگشت است
    - ایمیل تأیید ارسال می‌شود
    - backup data نگهداری می‌شود
    """,
    responses={
        200: {"description": "حساب کاربری با موفقیت حذف شد"},
        400: {"description": "عملیات مجاز نیست"},
        401: {"description": "احراز هویت ناموفق"}
    }
)
async def delete_current_user_account(
    request: Request,
    background_tasks: BackgroundTasks,
    reason: str = Query("user_request", description="دلیل حذف حساب"),
    confirm: bool = Query(False, description="تأیید نهایی حذف"),
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """حذف حساب کاربری"""
    try:
        if not confirm:
            raise ValidationError("لطفا برای حذف حساب، پارامتر confirm=true را ارسال کنید")
        
        client_info = get_client_info(request)
        
        result = await service.delete_user_account(
            user_id=user_id,
            requester_id=user_id,
            reason=reason,
            ip_address=client_info["ip_address"]
        )
        
        # پاکسازی داده‌ها در background
        background_tasks.add_task(
            service.cleanup_user_data,
            user_id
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
        logger.error(f"Delete user account error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== User Session Management ====================

@users_router.get(
    "/me/sessions",
    response_model=UserSessionsResponse,
    summary="دریافت session‌های کاربر",
    description="""
    دریافت لیست session‌های فعال کاربر جاری.
    
    **داده‌های هر session**:
    - دستگاه و مرورگر
    - آدرس IP
    - زمان ایجاد و آخرین فعالیت
    - وضعیت فعلی
    
    **امنیت**:
    - فقط کاربر جاری می‌تواند session‌های خود را ببیند
    - session‌های منقضی فیلتر می‌شوند
    """,
    responses={
        200: {"description": "لیست session‌ها بازگردانده شد"},
        401: {"description": "احراز هویت ناموفق"}
    }
)
async def get_user_sessions(
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """دریافت session‌های کاربر"""
    try:
        sessions = await service.get_user_sessions(
            user_id=user_id,
            requester_id=user_id
        )
        
        return UserSessionsResponse(**sessions)
        
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Get user sessions error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@users_router.delete(
    "/me/sessions",
    response_model=ApiResponse,
    summary="خاتمه session‌های کاربر",
    description="""
    خاتمه session‌های کاربر جاری.
    
    **گزینه‌ها**:
    - خاتمه session فعلی
    - خاتمه session خاص
    - خاتمه تمام session‌ها
    
    **امنیت**:
    - برای خاتمه تمام session‌ها نیاز به تأیید رمز عبور است
    - session‌های باطل شده به blacklist اضافه می‌شوند
    """,
    responses={
        200: {"description": "session‌ها با موفقیت خاتمه یافتند"},
        400: {"description": "داده‌های نامعتبر"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"}
    }
)
async def terminate_user_sessions(
    request: Request,
    data: TerminateSessions,
    user_id: int = Depends(get_current_user_id),
    service: UserService = Depends(get_user_service_async)
):
    """خاتمه session‌های کاربر"""
    try:
        client_info = get_client_info(request)
        
        result = await service.terminate_sessions(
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
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Terminate sessions error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== Admin User Management Routes ====================

@admin_users_router.post(
    "/",
    response_model=ApiResponse,
    status_code=status.HTTP_201_CREATED,
    summary="ایجاد کاربر جدید (ادمین)",
    description="""
    ایجاد کاربر جدید توسط ادمین.
    
    **تفاوت با ثبت‌نام معمولی**:
    - نیاز به دسترسی ادمین
    - امکان تنظیم نقش کاربر
    - امکان فعال‌سازی مستقیم حساب
    - عدم نیاز به تأیید ایمیل (اختیاری)
    
    **کاربردها**:
    - ایجاد حساب برای کارمندان
    - import کاربران از سیستم دیگر
    - ایجاد حساب تست
    """,
    responses={
        201: {"description": "کاربر با موفقیت ایجاد شد"},
        400: {"description": "داده‌های نامعتبر"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"},
        409: {"description": "تعارض داده"}
    }
)
@rate_limiter.limit("100 per hour")
async def admin_create_user(
    request: Request,
    data: UserCreate,
    activate: bool = Query(True, description="فعال‌سازی مستقیم حساب"),
    send_welcome_email: bool = Query(True, description="ارسال ایمیل خوش‌آمدگویی"),
    admin_id: int = Depends(get_current_admin_user),
    service: UserService = Depends(get_user_service_async)
):
    """ایجاد کاربر توسط ادمین"""
    try:
        client_info = get_client_info(request)
        
        # تنظیمات اضافی برای ایجاد توسط ادمین
        user_data = data.model_dump(exclude_unset=True)
        
        if activate:
            user_data["is_active"] = True
            user_data["email_verified"] = True
        
        result = await service.register_user(
            data=UserCreate(**user_data),
            ip_address=client_info["ip_address"]
        )
        
        # ارسال ایمیل خوش‌آمدگویی
        if send_welcome_email and settings.EMAIL_ENABLED:
            # این بخش نیاز به implementation دارد
            pass
        
        return result
        
    except ConflictError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=create_error_response(
                error="CONFLICT_ERROR",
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
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Admin create user error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@admin_users_router.get(
    "/",
    response_model=UserListResponse,
    summary="لیست کاربران (ادمین)",
    description="""
    دریافت لیست کاربران با فیلتر و صفحه‌بندی پیشرفته.
    
    **دسترسی**:
    - Admin: مشاهده تمام کاربران (فعال و غیرفعال)
    - Moderator: مشاهده کاربران فعال
    
    **فیلترها**:
    - جستجوی متنی (نام، ایمیل، تلفن)
    - فیلتر بر اساس نقش، وضعیت، جنسیت
    - فیلترهای زمانی (ایجاد، آخرین ورود)
    - فیلترهای تأیید (ایمیل، تلفن، ۲FA)
    
    **مرتب‌سازی**:
    - بر اساس نام، ایمیل، تاریخ ایجاد، آخرین ورود
    - صعودی یا نزولی
    """,
    responses={
        200: {"description": "لیست کاربران بازگردانده شد"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"}
    }
)
async def admin_list_users(
    request: Request,
    filter_params: UserFilter = Depends(),
    pagination: PaginationParams = Depends(pagination_params),
    admin_id: int = Depends(get_current_admin_user),
    service: UserService = Depends(get_user_service_async)
):
    """لیست کاربران (ادمین)"""
    try:
        result = await service.list_users(
            filter_params=filter_params,
            page=pagination.page,
            per_page=pagination.per_page,
            sort_by=pagination.sort_by,
            sort_order=pagination.sort_order,
            requester_id=admin_id
        )
        
        return result
        
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Admin list users error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@admin_users_router.get(
    "/search",
    response_model=List[UserMinimal],
    summary="جستجوی کاربران (ادمین)",
    description="""
    جستجوی سریع کاربران بر اساس نام، ایمیل یا تلفن.
    
    **ویژگی‌ها**:
    - جستجوی real-time
    - محدودیت تعداد نتایج (پیش‌فرض ۵۰)
    - فقط کاربران فعال
    - برای auto-complete مناسب است
    """,
    responses={
        200: {"description": "نتایج جستجو بازگردانده شد"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"}
    }
)
async def admin_search_users(
    request: Request,
    query: str = Query(..., min_length=2, description="عبارت جستجو"),
    limit: int = Query(50, ge=1, le=100, description="حداکثر تعداد نتایج"),
    admin_id: int = Depends(get_current_admin_user),
    service: UserService = Depends(get_user_service_async)
):
    """جستجوی کاربران (ادمین)"""
    try:
        users = await service.search_users(
            query=query,
            limit=limit,
            requester_id=admin_id
        )
        
        return users
        
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Admin search users error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@admin_users_router.get(
    "/{user_id}",
    response_model=UserRead,
    summary="دریافت اطلاعات کاربر (ادمین)",
    description="""
    دریافت اطلاعات کامل یک کاربر توسط ادمین.
    
    **دسترسی**:
    - Admin: مشاهده اطلاعات کامل تمام کاربران
    - Moderator: مشاهده اطلاعات کامل کاربران (غیر از super admin)
    
    **تفاوت با پروفایل عمومی**:
    - اطلاعات حساس (ایمیل، تلفن، ...) نمایش داده می‌شود
    - تاریخ‌ها و آمار کامل
    - metadata و تنظیمات
    """,
    responses={
        200: {"description": "اطلاعات کاربر بازگردانده شد"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"},
        404: {"description": "کاربر یافت نشد"}
    }
)
async def admin_get_user(
    user_id: int = Path(..., description="شناسه کاربر", ge=1),
    admin_id: int = Depends(get_current_admin_user),
    service: UserService = Depends(get_user_service_async)
):
    """دریافت اطلاعات کاربر (ادمین)"""
    try:
        user = await service.get_user_profile(
            user_id=user_id,
            requester_id=admin_id
        )
        return user
        
    except NotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=create_error_response(
                error="USER_NOT_FOUND",
                details={"message": str(e)}
            )
        )
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Admin get user error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@admin_users_router.put(
    "/{user_id}",
    response_model=UserRead,
    summary="به‌روزرسانی کاربر (ادمین)",
    description="""
    به‌روزرسانی اطلاعات کاربر توسط ادمین.
    
    **قابلیت‌های ویژه ادمین**:
    - تغییر نقش کاربر
    - تغییر وضعیت حساب (فعال/غیرفعال/معلق)
    - تأیید دستی ایمیل/تلفن
    - تنظیم metadata اضافی
    
    **امنیت**:
    - فقط admin می‌تواند نقش super admin را تغییر دهد
    - نمی‌توان آخرین super admin را غیرفعال کرد
    - تغییرات audit می‌شوند
    """,
    responses={
        200: {"description": "کاربر با موفقیت به‌روزرسانی شد"},
        400: {"description": "داده‌های نامعتبر"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"},
        404: {"description": "کاربر یافت نشد"},
        409: {"description": "تعارض داده"}
    }
)
async def admin_update_user(
    request: Request,
    user_id: int = Path(..., description="شناسه کاربر", ge=1),
    data: UserUpdate = Body(...),
    admin_id: int = Depends(get_current_admin_user),
    service: UserService = Depends(get_user_service_async)
):
    """به‌روزرسانی کاربر توسط ادمین"""
    try:
        client_info = get_client_info(request)
        
        user = await service.update_user_profile(
            user_id=user_id,
            data=data,
            requester_id=admin_id,
            ip_address=client_info["ip_address"]
        )
        
        return user
        
    except NotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=create_error_response(
                error="USER_NOT_FOUND",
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
    except ConflictError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=create_error_response(
                error="CONFLICT_ERROR",
                details={
                    "message": e.message,
                    "field": e.field,
                    "value": e.value
                }
            )
        )
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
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
        logger.error(f"Admin update user error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@admin_users_router.delete(
    "/{user_id}",
    response_model=ApiResponse,
    summary="حذف کاربر (ادمین)",
    description="""
    حذف کاربر توسط ادمین.
    
    **گزینه‌ها**:
    - Soft delete: غیرفعال کردن حساب (پیش‌فرض)
    - Hard delete: حذف کامل از دیتابیس
    
    **محدودیت‌ها**:
    - نمی‌توان آخرین super admin را حذف کرد
    - hard delete فقط توسط super admin مجاز است
    - hard delete نیاز به تأیید اضافی دارد
    
    **تأثیرات**:
    - Soft delete: امکان بازیابی تا ۳۰ روز
    - Hard delete: حذف کامل و غیرقابل بازگشت
    """,
    responses={
        200: {"description": "کاربر با موفقیت حذف شد"},
        400: {"description": "عملیات مجاز نیست"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"},
        404: {"description": "کاربر یافت نشد"}
    }
)
async def admin_delete_user(
    request: Request,
    user_id: int = Path(..., description="شناسه کاربر", ge=1),
    hard_delete: bool = Query(False, description="حذف کامل از دیتابیس"),
    reason: str = Query("admin_request", description="دلیل حذف"),
    admin_id: int = Depends(get_current_admin_user),
    service: UserService = Depends(get_user_service_async)
):
    """حذف کاربر توسط ادمین"""
    try:
        # بررسی مجوز برای hard delete
        if hard_delete:
            admin_user = service.repo.get_by_id(admin_id)
            if admin_user.role != "super_admin":
                raise AuthorizationError("فقط super admin می‌تواند کاربران را حذف کامل کند")
        
        client_info = get_client_info(request)
        
        if hard_delete:
            # Hard delete
            result = await service.hard_delete_user(
                user_id=user_id,
                requester_id=admin_id,
                reason=reason,
                ip_address=client_info["ip_address"]
            )
        else:
            # Soft delete
            result = await service.delete_user_account(
                user_id=user_id,
                requester_id=admin_id,
                reason=reason,
                ip_address=client_info["ip_address"]
            )
        
        return result
        
    except NotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=create_error_response(
                error="USER_NOT_FOUND",
                details={"message": str(e)}
            )
        )
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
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
        logger.error(f"Admin delete user error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@admin_users_router.post(
    "/{user_id}/restore",
    response_model=ApiResponse,
    summary="بازیابی کاربر (ادمین)",
    description="""
    بازیابی کاربر soft-deleted شده.
    
    **کاربردها**:
    - بازیابی کاربری که به اشتباه حذف شده
    - فعال‌سازی مجدد حساب کارمند
    - بازیابی پس از دوره تست
    
    **تأثیرات**:
    - حساب فعال می‌شود
    - session‌های قدیمی باطل می‌مانند
    - نیاز به ورود مجدد
    """,
    responses={
        200: {"description": "کاربر با موفقیت بازیابی شد"},
        400: {"description": "کاربر فعال است یا عملیات مجاز نیست"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"},
        404: {"description": "کاربر یافت نشد"}
    }
)
async def admin_restore_user(
    request: Request,
    user_id: int = Path(..., description="شناسه کاربر", ge=1),
    admin_id: int = Depends(get_current_admin_user),
    service: UserService = Depends(get_user_service_async)
):
    """بازیابی کاربر توسط ادمین"""
    try:
        client_info = get_client_info(request)
        
        result = await service.restore_user(
            user_id=user_id,
            requester_id=admin_id,
            ip_address=client_info["ip_address"]
        )
        
        return ApiResponse(
            success=True,
            message="کاربر با موفقیت بازیابی شد",
            data={"user_id": user_id}
        )
        
    except NotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=create_error_response(
                error="USER_NOT_FOUND",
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
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Admin restore user error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@admin_users_router.post(
    "/{user_id}/verify/email",
    response_model=ApiResponse,
    summary="تأیید دستی ایمیل (ادمین)",
    description="""
    تأیید دستی ایمیل کاربر توسط ادمین.
    
    **کاربردها**:
    - حل مشکل تأیید ایمیل
    - تأیید ایمیل کارمندان
    - تست سیستم
    
    **امنیت**:
    - فقط برای موارد خاص استفاده شود
    - audit log ثبت می‌شود
    - ایمیل تأیید به کاربر ارسال می‌شود
    """,
    responses={
        200: {"description": "ایمیل با موفقیت تأیید شد"},
        400: {"description": "ایمیل قبلاً تأیید شده است"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"},
        404: {"description": "کاربر یافت نشد"}
    }
)
async def admin_verify_user_email(
    request: Request,
    user_id: int = Path(..., description="شناسه کاربر", ge=1),
    admin_id: int = Depends(get_current_admin_user),
    service: UserService = Depends(get_user_service_async)
):
    """تأیید دستی ایمیل توسط ادمین"""
    try:
        client_info = get_client_info(request)
        
        result = await service.verify_user_email_manual(
            user_id=user_id,
            requester_id=admin_id,
            ip_address=client_info["ip_address"]
        )
        
        return result
        
    except NotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=create_error_response(
                error="USER_NOT_FOUND",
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
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Admin verify email error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@admin_users_router.post(
    "/{user_id}/lock",
    response_model=ApiResponse,
    summary="قفل کردن حساب کاربر (ادمین)",
    description="""
    قفل کردن حساب کاربر توسط ادمین.
    
    **دلایل قفل**:
    - فعالیت مشکوک
    - نقض قوانین
    - درخواست کاربر
    - دلایل امنیتی
    
    **تأثیرات**:
    - کاربر نمی‌تواند وارد شود
    - session‌های موجود باطل می‌شوند
    - ایمیل اطلاع‌رسانی ارسال می‌شود
    
    **مدت زمان**:
    - موقت (تا زمان مشخص)
    - دائمی (تا زمانی که ادمین باز کند)
    """,
    responses={
        200: {"description": "حساب با موفقیت قفل شد"},
        400: {"description": "حساب قبلاً قفل شده است"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"},
        404: {"description": "کاربر یافت نشد"}
    }
)
async def admin_lock_user_account(
    request: Request,
    user_id: int = Path(..., description="شناسه کاربر", ge=1),
    reason: str = Query(..., description="دلیل قفل کردن حساب"),
    duration_hours: Optional[int] = Query(None, description="مدت زمان قفل (ساعت)"),
    admin_id: int = Depends(get_current_admin_user),
    service: UserService = Depends(get_user_service_async)
):
    """قفل کردن حساب کاربر توسط ادمین"""
    try:
        client_info = get_client_info(request)
        
        result = await service.lock_user_account(
            user_id=user_id,
            reason=reason,
            duration_hours=duration_hours,
            requester_id=admin_id,
            ip_address=client_info["ip_address"]
        )
        
        return result
        
    except NotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=create_error_response(
                error="USER_NOT_FOUND",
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
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Admin lock user error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@admin_users_router.post(
    "/{user_id}/unlock",
    response_model=ApiResponse,
    summary="باز کردن قفل حساب (ادمین)",
    description="""
    باز کردن قفل حساب کاربر توسط ادمین.
    
    **کاربردها**:
    - پس از بررسی و رفع مشکل
    - درخواست کاربر
    - پایان دوره قفل
    
    **تأثیرات**:
    - کاربر می‌تواند وارد شود
    - شمارنده تلاش‌های ناموفق ریست می‌شود
    - ایمیل اطلاع‌رسانی ارسال می‌شود
    """,
    responses={
        200: {"description": "قفل حساب باز شد"},
        400: {"description": "حساب قفل نیست"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"},
        404: {"description": "کاربر یافت نشد"}
    }
)
async def admin_unlock_user_account(
    request: Request,
    user_id: int = Path(..., description="شناسه کاربر", ge=1),
    admin_id: int = Depends(get_current_admin_user),
    service: UserService = Depends(get_user_service_async)
):
    """باز کردن قفل حساب توسط ادمین"""
    try:
        client_info = get_client_info(request)
        
        result = await service.unlock_user_account(
            user_id=user_id,
            requester_id=admin_id,
            ip_address=client_info["ip_address"]
        )
        
        return result
        
    except NotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=create_error_response(
                error="USER_NOT_FOUND",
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
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Admin unlock user error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== Bulk Operations ====================

@admin_users_router.post(
    "/bulk",
    response_model=ApiResponse,
    status_code=status.HTTP_201_CREATED,
    summary="ایجاد دسته‌ای کاربران",
    description="""
    ایجاد چندین کاربر به صورت یکجا.
    
    **محدودیت‌ها**:
    - حداکثر ۱۰۰ کاربر در هر درخواست
    - ایمیل‌ها باید یکتا باشند
    - نیاز به دسترسی super admin
    
    **کاربردها**:
    - import از سیستم دیگر
    - ایجاد حساب برای کلاس/گروه
    - migration داده‌ها
    
    **خروجی**:
    - تعداد موفق/ناموفق
    - لیست خطاها (اگر وجود داشته باشد)
    - شناسه کاربران ایجاد شده
    """,
    responses={
        201: {"description": "کاربران با موفقیت ایجاد شدند"},
        400: {"description": "داده‌های نامعتبر"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"},
        413: {"description": "تعداد کاربران بیش از حد مجاز"}
    }
)
@rate_limiter.limit("10 per hour")
async def bulk_create_users(
    request: Request,
    data: BulkUserCreate,
    background_tasks: BackgroundTasks,
    admin_id: int = Depends(get_current_super_admin),
    service: UserService = Depends(get_user_service_async)
):
    """ایجاد دسته‌ای کاربران"""
    try:
        client_info = get_client_info(request)
        
        result = await service.bulk_create_users(
            data=data,
            requester_id=admin_id,
            ip_address=client_info["ip_address"]
        )
        
        # ارسال ایمیل‌ها در background
        background_tasks.add_task(
            service.send_bulk_welcome_emails,
            user_ids=result.get("user_ids", [])
        )
        
        return ApiResponse(
            success=True,
            message=f"{result['successful']} کاربر از {result['total']} با موفقیت ایجاد شدند",
            data=result
        )
        
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=create_error_response(
                error="VALIDATION_ERROR",
                details={"message": str(e)}
            )
        )
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Bulk create users error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== Statistics & Analytics ====================

@admin_users_router.get(
    "/stats",
    response_model=UserStatsResponse,
    summary="آمار کاربران",
    description="""
    دریافت آمار و تحلیل کاربران سیستم.
    
    **داده‌های آماری**:
    - تعداد کل کاربران
    - کاربران فعال/غیرفعال
    - کاربران جدید (امروز، هفته، ماه)
    - توزیع بر اساس نقش
    - توزیع بر اساس وضعیت
    - آمار تأیید (ایمیل، تلفن، ۲FA)
    
    **کاربردها**:
    - dashboard مدیریتی
    - گزارش‌گیری
    - تحلیل رشد
    """,
    responses={
        200: {"description": "آمار کاربران بازگردانده شد"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"}
    }
)
async def get_user_statistics(
    admin_id: int = Depends(get_current_admin_user),
    service: UserService = Depends(get_user_service_async)
):
    """دریافت آمار کاربران"""
    try:
        stats = await service.get_user_statistics(requester_id=admin_id)
        return stats
        
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Get user statistics error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== Export & Import ====================

@admin_users_router.post(
    "/export",
    summary="خروجی گرفتن از کاربران",
    description="""
    خروجی گرفتن از لیست کاربران در فرمت‌های مختلف.
    
    **فرمت‌های پشتیبانی شده**:
    - JSON: برای backup و integration
    - CSV: برای Excel و تحلیل داده
    
    **فیلترها**:
    - می‌تواند شامل تمام فیلترهای لیست کاربران باشد
    - فقط کاربران منطبق با فیلتر export می‌شوند
    
    **محدودیت‌ها**:
    - حداکثر ۱۰۰۰۰ کاربر در هر export
    - نیاز به دسترسی admin
    - فایل به صورت stream بازگردانده می‌شود
    """,
    responses={
        200: {
            "description": "فایل export بازگردانده شد",
            "content": {
                "application/json": {},
                "text/csv": {}
            }
        },
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"}
    }
)
async def export_users(
    request: Request,
    data: UserExportRequest,
    admin_id: int = Depends(get_current_admin_user),
    service: UserService = Depends(get_user_service_async)
):
    """خروجی گرفتن از کاربران"""
    try:
        result = await service.export_users(
            data=data,
            requester_id=admin_id
        )
        
        # بازگرداندن فایل
        headers = {
            "Content-Disposition": f"attachment; filename={result['filename']}",
            "Content-Type": result["content_type"]
        }
        
        return Response(
            content=result["content"],
            headers=headers,
            media_type=result["content_type"]
        )
        
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Export users error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== Health & Maintenance ====================

@admin_users_router.post(
    "/cleanup",
    response_model=ApiResponse,
    summary="پاکسازی داده‌های کاربران",
    description="""
    پاکسازی داده‌های قدیمی و غیرضروری کاربران.
    
    **موارد پاکسازی**:
    - session‌های منقضی شده
    - توکن‌های blacklist منقضی شده
    - کاربران soft-deleted قدیمی (بیش از ۳۰ روز)
    - فایل‌های موقت آواتار
    
    **امنیت**:
    - فقط super admin مجاز است
    - backup قبل از پاکسازی توصیه می‌شود
    - عملیات در background انجام می‌شود
    """,
    responses={
        200: {"description": "پاکسازی شروع شد"},
        401: {"description": "احراز هویت ناموفق"},
        403: {"description": "دسترسی غیرمجاز"}
    }
)
async def cleanup_user_data(
    background_tasks: BackgroundTasks,
    admin_id: int = Depends(get_current_super_admin),
    service: UserService = Depends(get_user_service_async)
):
    """پاکسازی داده‌های کاربران"""
    try:
        # اجرای پاکسازی در background
        background_tasks.add_task(
            service.cleanup_expired_data
        )
        
        return ApiResponse(
            success=True,
            message="پاکسازی داده‌های قدیمی شروع شد"
        )
        
    except AuthorizationError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=create_error_response(
                error="FORBIDDEN",
                details={"message": str(e)}
            )
        )
    except Exception as e:
        logger.error(f"Cleanup user data error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== Utility Routes ====================

@users_router.get(
    "/check/email/{email}",
    response_model=ApiResponse,
    summary="بررسی وجود ایمیل",
    description="""
    بررسی اینکه آیا ایمیل در سیستم ثبت‌نام شده است یا نه.
    
    **کاربردها**:
    - بررسی قبل از ثبت‌نام
    - بازیابی حساب
    - فرم‌های پیش‌نهاد دوستی
    
    **امنیت**:
    - Rate limiting برای جلوگیری از enumeration
    - عدم افشای اطلاعات کاربر
    - فقط وضعیت وجود/عدم وجود بازگردانده می‌شود
    """,
    responses={
        200: {"description": "وضعیت ایمیل بازگردانده شد"},
        429: {"description": "محدودیت درخواست"}
    }
)
@rate_limiter.limit("30 per minute")
async def check_email_exists(
    email: str = Path(..., description="آدرس ایمیل"),
    service: UserService = Depends(get_user_service_async)
):
    """بررسی وجود ایمیل"""
    try:
        exists = await service.check_email_exists(email)
        
        return ApiResponse(
            success=True,
            data={"exists": exists}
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
        logger.error(f"Check email exists error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


@users_router.get(
    "/suggest/username/{name}",
    response_model=ApiResponse,
    summary="پیشنهاد نام کاربری",
    description="""
    تولید پیشنهادات برای نام کاربری بر اساس نام واقعی.
    
    **الگوریتم**:
    - ترکیب نام و نام خانوادگی
    - اضافه کردن اعداد تصادفی
    - حذف کاراکترهای غیرمجاز
    - بررسی یکتایی
    
    **کاربردها**:
    - ثبت‌نام سریع
    - پیشنهاد در فرم‌ها
    - تولید خودکار username
    """,
    responses={
        200: {"description": "پیشنهادات نام کاربری بازگردانده شد"},
        400: {"description": "نام نامعتبر است"}
    }
)
async def suggest_usernames(
    name: str = Path(..., min_length=2, description="نام واقعی"),
    count: int = Query(5, ge=1, le=10, description="تعداد پیشنهادات"),
    service: UserService = Depends(get_user_service_async)
):
    """پیشنهاد نام کاربری"""
    try:
        suggestions = await service.suggest_usernames(name, count)
        
        return ApiResponse(
            success=True,
            data={"suggestions": suggestions}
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
        logger.error(f"Suggest usernames error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )


# ==================== Combine All Routers ====================

# این تابع تمام روترها را ترکیب می‌کند
def setup_user_routes(app):
    """تنظیم تمام routeهای کاربر"""
    app.include_router(users_router)
    app.include_router(admin_users_router)
    app.include_router(public_users_router)
    
    logger.info("User routes setup completed")


# ==================== Webhook Endpoints ====================

@users_router.post(
    "/webhook/events",
    status_code=status.HTTP_200_OK,
    summary="Webhook برای رویدادهای کاربر",
    description="""
    دریافت رویدادهای کاربر از سرویس‌های خارجی.
    
    **اعتبارسنجی**:
    - بررسی signature header
    - بررسی IP source
    - Rate limiting
    
    **رویدادهای پشتیبانی شده**:
    - user.created (از سیستم دیگر)
    - user.updated (از سیستم دیگر)
    - user.deleted (از سیستم دیگر)
    
    **امنیت**:
    - نیاز به API key
    - فقط از IP‌های معتبر
    - بررسی payload integrity
    """,
    responses={
        200: {"description": "رویداد دریافت و پردازش شد"},
        400: {"description": "رویداد نامعتبر"},
        401: {"description": "API key نامعتبر"},
        429: {"description": "محدودیت درخواست"}
    }
)
@rate_limiter.limit("1000 per hour")
async def user_webhook(
    request: Request,
    event: UserEvent,
    x_api_key: str = Header(..., alias="X-API-Key"),
    x_signature: str = Header(..., alias="X-Signature"),
    background_tasks: BackgroundTasks,
    service: UserService = Depends(get_user_service_async)
):
    """Webhook برای رویدادهای کاربر"""
    try:
        # اعتبارسنجی API key
        if not await service.validate_webhook_api_key(x_api_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API key نامعتبر"
            )
        
        # اعتبارسنجی signature
        client_info = get_client_info(request)
        if not await service.validate_webhook_signature(
            payload=event.model_dump(),
            signature=x_signature,
            api_key=x_api_key
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Signature نامعتبر"
            )
        
        # پردازش رویداد در background
        background_tasks.add_task(
            service.process_webhook_event,
            event=event,
            source_ip=client_info["ip_address"]
        )
        
        return ApiResponse(
            success=True,
            message="رویداد دریافت و در صف پردازش قرار گرفت"
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"User webhook error: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=create_error_response(
                error="INTERNAL_SERVER_ERROR",
                details={"message": "خطای داخلی سرور"}
            )
        )
