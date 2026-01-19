from datetime import datetime
from typing import Optional, List, Dict, Any
from enum import Enum
import re
from uuid import UUID

from pydantic import (
    BaseModel, 
    EmailStr, 
    Field, 
    SecretStr, 
    root_validator, 
    validator,
    constr
)


# ==================== Enums ====================

class UserRole(str, Enum):
    USER = "user"
    ADMIN = "admin"
    MODERATOR = "moderator"
    EDITOR = "editor"


class UserStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    SUSPENDED = "suspended"


# ==================== Core Models ====================

class UserBase(BaseModel):
    """مدل پایه کاربر با اعتبارسنجی ایرانی"""
    name: constr(min_length=2, max_length=100) = Field(
        ...,
        description="نام کامل به فارسی یا انگلیسی",
        example="علی محمدی",
        pattern=r"^[\u0600-\u06FF\sA-Za-z\-\.']+$"
    )
    
    email: EmailStr = Field(
        ...,
        description="ایمیل معتبر",
        example="ali@example.com"
    )
    
    phone: Optional[constr(min_length=10, max_length=20)] = Field(
        None,
        description="شماره موبایل ایرانی",
        example="+989123456789"
    )
    
    role: UserRole = Field(
        default=UserRole.USER,
        description="نقش کاربر"
    )

    @validator('phone', pre=True, always=True)
    def validate_iranian_phone(cls, v):
        """اعتبارسنجی و نرمال‌سازی شماره موبایل ایران"""
        if not v:
            return None
            
        v = str(v).strip()
        
        # حذف کاراکترهای غیرعددی
        digits = re.sub(r'\D', '', v)
        
        # بررسی فرمت‌های مختلف
        if digits.startswith('98') and len(digits) == 12:
            return f'+{digits}'
        elif digits.startswith('9') and len(digits) == 10:
            return f'+98{digits}'
        elif digits.startswith('0') and len(digits) == 11:
            return f'+98{digits[1:]}'
        elif v.startswith('+') and re.match(r'^\+\d{10,15}$', v):
            return v
        else:
            raise ValueError('فرمت شماره موبایل نامعتبر است (مثال: 09123456789 یا +989123456789)')

    class Config:
        use_enum_values = True
        anystr_strip_whitespace = True
        validate_assignment = True


class UserCreate(UserBase):
    """مدل ساخت کاربر جدید"""
    password: SecretStr = Field(
        ...,
        min_length=8,
        max_length=128,
        description="رمز عبور قوی",
        example="StrongPass123!"
    )
    
    confirm_password: SecretStr = Field(
        ...,
        description="تکرار رمز عبور",
        example="StrongPass123!"
    )

    @root_validator
    def validate_creation(cls, values):
        """اعتبارسنجی جامع ساخت کاربر"""
        # بررسی تطابق رمزهای عبور
        password = values.get('password')
        confirm_password = values.get('confirm_password')
        
        if password and confirm_password:
            p = password.get_secret_value()
            cp = confirm_password.get_secret_value()
            
            if p != cp:
                raise ValueError('رمز عبور و تکرار آن مطابقت ندارند')
            
            # بررسی قدرت رمز عبور
            cls._validate_password_strength(p)
        
        return values
    
    @staticmethod
    def _validate_password_strength(password: str):
        """اعتبارسنجی قدرت رمز عبور"""
        errors = []
        
        if len(password) < 8:
            errors.append("حداقل ۸ کاراکتر")
        
        if not re.search(r'[A-Z]', password):
            errors.append("حداقل یک حرف بزرگ انگلیسی")
        
        if not re.search(r'[a-z]', password):
            errors.append("حداقل یک حرف کوچک انگلیسی")
        
        if not re.search(r'\d', password):
            errors.append("حداقل یک عدد")
        
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            errors.append("حداقل یک کاراکتر خاص")
        
        if errors:
            raise ValueError(f"رمز عبور ضعیف: {', '.join(errors)}")


class UserUpdate(BaseModel):
    """مدل به‌روزرسانی کاربر (فقط فیلدهای ارسال شده)"""
    name: Optional[constr(min_length=2, max_length=100)] = None
    email: Optional[EmailStr] = None
    phone: Optional[constr(min_length=10, max_length=20)] = None
    role: Optional[UserRole] = None
    status: Optional[UserStatus] = None
    is_active: Optional[bool] = None

    @validator('phone', pre=True, always=True)
    def validate_phone_update(cls, v):
        """اعتبارسنجی تلفن در به‌روزرسانی"""
        if not v:
            return None
        return UserBase.validate_iranian_phone(v)

    class Config:
        use_enum_values = True
        anystr_strip_whitespace = True
        extra = 'ignore'


# ==================== Authentication Models ====================

class UserLogin(BaseModel):
    """مدل ورود کاربر"""
    email: EmailStr
    password: SecretStr
    remember_me: bool = False


class UserChangePassword(BaseModel):
    """مدل تغییر رمز عبور"""
    current_password: SecretStr
    new_password: SecretStr
    confirm_new_password: SecretStr

    @root_validator
    def validate_password_change(cls, values):
        current = values.get('current_password')
        new = values.get('new_password')
        confirm = values.get('confirm_new_password')
        
        if not all([current, new, confirm]):
            raise ValueError('تمام فیلدها الزامی هستند')
        
        c = current.get_secret_value()
        n = new.get_secret_value()
        cn = confirm.get_secret_value()
        
        if n != cn:
            raise ValueError('رمز عبور جدید و تکرار آن مطابقت ندارند')
        
        if n == c:
            raise ValueError('رمز عبور جدید باید متفاوت باشد')
        
        UserCreate._validate_password_strength(n)
        
        return values


class UserResetPasswordRequest(BaseModel):
    """درخواست بازنشانی رمز عبور"""
    email: EmailStr


class UserResetPassword(BaseModel):
    """بازنشانی رمز عبور"""
    token: str
    new_password: SecretStr
    confirm_new_password: SecretStr

    @root_validator
    def validate_reset_password(cls, values):
        new = values.get('new_password')
        confirm = values.get('confirm_new_password')
        
        if new and confirm:
            n = new.get_secret_value()
            cn = confirm.get_secret_value()
            
            if n != cn:
                raise ValueError('رمز عبور جدید و تکرار آن مطابقت ندارند')
            
            UserCreate._validate_password_strength(n)
        
        return values


# ==================== Read Models ====================

class UserRead(BaseModel):
    """اطلاعات کامل کاربر برای پاسخ API"""
    id: int
    uuid: UUID
    name: str
    email: EmailStr
    phone: Optional[str]
    role: UserRole
    status: UserStatus
    is_active: bool
    email_verified: bool
    phone_verified: bool
    created_at: datetime
    updated_at: datetime
    last_login_at: Optional[datetime]
    login_count: int = 0

    class Config:
        orm_mode = True
        use_enum_values = True
        json_encoders = {
            datetime: lambda v: v.isoformat(),
            UUID: lambda v: str(v)
        }


class UserPublic(BaseModel):
    """اطلاعات عمومی کاربر"""
    id: int
    name: str
    role: UserRole
    
    class Config:
        orm_mode = True


# ==================== Token Models ====================

class TokenResponse(BaseModel):
    """پاسخ توکن JWT"""
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_token: Optional[str] = None
    user: UserRead


class RefreshTokenRequest(BaseModel):
    """درخواست توکن جدید"""
    refresh_token: str


# ==================== Filter & Search Models ====================

class UserFilter(BaseModel):
    """فیلترهای جستجوی کاربران"""
    name: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    role: Optional[UserRole] = None
    status: Optional[UserStatus] = None
    email_verified: Optional[bool] = None
    phone_verified: Optional[bool] = None
    is_active: Optional[bool] = None
    created_after: Optional[datetime] = None
    created_before: Optional[datetime] = None
    
    class Config:
        use_enum_values = True


class UserSort(str, Enum):
    """فیلدهای مرتب‌سازی"""
    NAME = "name"
    EMAIL = "email"
    CREATED_AT = "created_at"
    LAST_LOGIN = "last_login_at"


# ==================== List & Response Models ====================

class UserListResponse(BaseModel):
    """پاسخ لیست کاربران"""
    total: int
    page: int
    per_page: int
    total_pages: int
    users: List[UserRead]


class PaginationParams(BaseModel):
    """پارامترهای صفحه‌بندی"""
    page: int = Field(1, ge=1)
    per_page: int = Field(20, ge=1, le=100)
    sort_by: UserSort = UserSort.CREATED_AT
    sort_order: str = Field("desc", pattern="^(asc|desc)$")


# ==================== Response Wrappers ====================

class ApiResponse(BaseModel):
    """قالب استاندارد پاسخ API"""
    success: bool = True
    message: Optional[str] = None
    data: Optional[Dict[str, Any]] = None
    errors: Optional[List[str]] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class ErrorResponse(BaseModel):
    """قالب استاندارد خطا"""
    success: bool = False
    error: str
    details: Optional[Dict[str, Any]] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


# ==================== Verification Models ====================

class EmailVerification(BaseModel):
    """تأیید ایمیل"""
    token: str


class PhoneVerification(BaseModel):
    """تأیید تلفن"""
    phone: str
    code: constr(min_length=6, max_length=6, pattern=r'^\d{6}$')


# ==================== Bulk Operations ====================

class BulkUserCreate(BaseModel):
    """ایجاد دسته‌ای کاربران"""
    users: List[UserCreate] = Field(..., max_items=100)
    
    @validator('users')
    def validate_unique_emails(cls, v):
        emails = [user.email for user in v]
        if len(emails) != len(set(emails)):
            raise ValueError('ایمیل‌ها تکراری هستند')
        return v


class BulkUserUpdate(BaseModel):
    """به‌روزرسانی دسته‌ای"""
    user_ids: List[int] = Field(..., max_items=100)
    update_data: UserUpdate


# ==================== Stats & Analytics ====================

class UserStats(BaseModel):
    """آمار کاربران"""
    total: int
    active: int
    inactive: int
    suspended: int
    new_today: int
    new_week: int
    by_role: Dict[str, int]
    verified_emails: int
    verified_phones: int


# ==================== Session Management ====================

class UserSession(BaseModel):
    """اطلاعات session"""
    id: int
    device_info: Optional[str]
    ip_address: Optional[str]
    created_at: datetime
    last_active: datetime
    is_current: bool
    
    class Config:
        orm_mode = True


class TerminateSessions(BaseModel):
    """خاتمه sessionها"""
    session_ids: List[int]
    password: Optional[SecretStr] = None


# ==================== Export/Import Models ====================

class UserExportRequest(BaseModel):
    """درخواست خروجی"""
    format: str = Field("json", pattern="^(json|csv)$")
    fields: List[str] = Field(default=["id", "name", "email", "role", "created_at"])
    filter: Optional[UserFilter] = None


class UserImportResult(BaseModel):
    """نتیجه وارد کردن"""
    total: int
    successful: int
    failed: int
    errors: List[str] = []


# ==================== Webhook Events ====================

class UserEvent(BaseModel):
    """رویداد کاربر"""
    event_type: str  # user.created, user.updated, user.deleted, etc.
    user_id: int
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    data: Dict[str, Any] = {}
    
    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


# ==================== Permission Models ====================

class Permission(BaseModel):
    """دسترسی"""
    id: str
    name: str
    description: Optional[str]


class UserPermissions(BaseModel):
    """دسترسی‌های کاربر"""
    user_id: int
    role: str
    permissions: List[str]
    effective_permissions: Dict[str, bool] = {}


# ==================== Helper Functions ====================

def create_success_response(
    data: Any = None, 
    message: str = "عملیات موفقیت‌آمیز بود",
    **kwargs
) -> Dict[str, Any]:
    """تابع کمکی برای ایجاد پاسخ موفق"""
    response = {
        "success": True,
        "message": message,
        "timestamp": datetime.utcnow().isoformat()
    }
    
    if data is not None:
        response["data"] = data
    
    response.update(kwargs)
    return response


def create_error_response(
    error: str,
    details: Any = None,
    **kwargs
) -> Dict[str, Any]:
    """تابع کمکی برای ایجاد پاسخ خطا"""
    response = {
        "success": False,
        "error": error,
        "timestamp": datetime.utcnow().isoformat()
    }
    
    if details is not None:
        response["details"] = details
    
    response.update(kwargs)
    return response
