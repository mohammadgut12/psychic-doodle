from datetime import datetime, date
from typing import Optional, List, Dict, Any, Union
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
    conint, 
    constr,
    HttpUrl
)
from pydantic.networks import AnyHttpUrl
from pydantic.types import PaymentCardNumber, constr

from core.config import settings


# ==================== Enums ====================

class UserRole(str, Enum):
    """انواع نقش‌های کاربری"""
    USER = "user"
    ADMIN = "admin"
    MODERATOR = "moderator"
    EDITOR = "editor"
    VIEWER = "viewer"
    SUPER_ADMIN = "super_admin"
    CUSTOMER = "customer"
    AGENT = "agent"
    SUPPORT = "support"


class UserStatus(str, Enum):
    """وضعیت‌های کاربر"""
    ACTIVE = "active"
    INACTIVE = "inactive"
    SUSPENDED = "suspended"
    PENDING = "pending"
    LOCKED = "locked"
    DELETED = "deleted"


class Gender(str, Enum):
    """جنسیت"""
    MALE = "male"
    FEMALE = "female"
    OTHER = "other"
    PREFER_NOT_TO_SAY = "prefer_not_to_say"


class NotificationPreference(str, Enum):
    """تنظیمات نوتیفیکیشن"""
    ALL = "all"
    IMPORTANT = "important"
    NONE = "none"


class Language(str, Enum):
    """زبان‌های پشتیبانی شده"""
    FA = "fa"  # فارسی
    EN = "en"  # انگلیسی
    AR = "ar"  # عربی
    TR = "tr"  # ترکی


# ==================== Base Models ====================

class UserBase(BaseModel):
    """
    مدل پایه کاربر با اعتبارسنجی‌های پیشرفته
    """
    
    name: constr(min_length=2, max_length=100) = Field(
        ...,
        description="نام و نام خانوادگی",
        example="علی محمدی",
        pattern=r"^[\u0600-\u06FF\sA-Za-z\-\.']+$"  # فارسی، انگلیسی، فاصله، خط تیره، نقطه
    )
    
    email: EmailStr = Field(
        ...,
        description="آدرس ایمیل معتبر",
        example="ali.mohammadi@example.com",
        max_length=254  # RFC 5321 limit
    )
    
    phone: Optional[constr(min_length=10, max_length=20)] = Field(
        None,
        description="شماره تلفن با فرمت بین‌المللی",
        example="+989123456789"
    )
    
    role: UserRole = Field(
        default=UserRole.USER,
        description="نقش کاربر در سیستم"
    )
    
    avatar_url: Optional[AnyHttpUrl] = Field(
        None,
        description="آدرس تصویر پروفایل"
    )
    
    bio: Optional[constr(max_length=500)] = Field(
        None,
        description="درباره کاربر",
        example="برنامه‌نویس با ۵ سال تجربه در توسعه وب"
    )
    
    gender: Optional[Gender] = Field(
        None,
        description="جنسیت"
    )
    
    birth_date: Optional[date] = Field(
        None,
        description="تاریخ تولد",
        example="1990-01-15"
    )
    
    language: Language = Field(
        default=Language.FA,
        description="زبان انتخابی"
    )
    
    timezone: str = Field(
        default="Asia/Tehran",
        description="منطقه زمانی",
        example="Asia/Tehran",
        pattern=r"^[A-Za-z_]+/[A-Za-z_]+$"
    )
    
    notification_preference: NotificationPreference = Field(
        default=NotificationPreference.IMPORTANT,
        description="تنظیمات نوتیفیکیشن"
    )
    
    @validator('name')
    def validate_name(cls, v):
        """اعتبارسنجی نام"""
        v = v.strip()
        
        # بررسی نام‌های غیرمجاز
        forbidden_names = ['admin', 'root', 'system', 'test', 'user']
        if v.lower() in forbidden_names:
            raise ValueError('این نام مجاز نیست')
        
        # بررسی تکراری بودن کلمات
        words = v.split()
        if len(words) < 1 or len(words) > 4:
            raise ValueError('نام باید بین ۱ تا ۴ کلمه باشد')
        
        return v
    
    @validator('phone', pre=True, always=True)
    def validate_and_normalize_phone(cls, v):
        """اعتبارسنجی و نرمال‌سازی شماره تلفن"""
        if v is None or v == "":
            return None
        
        v = str(v).strip()
        
        # حذف کاراکترهای غیرعددی
        digits = re.sub(r'\D', '', v)
        
        # بررسی طول
        if len(digits) < 10 or len(digits) > 15:
            raise ValueError('شماره تلفن باید بین ۱۰ تا ۱۵ رقم باشد')
        
        # فرمت ایران
        if digits.startswith('98') and len(digits) == 12:
            # 989123456789 -> +989123456789
            return f'+{digits}'
        elif digits.startswith('9') and len(digits) == 10:
            # 9123456789 -> +989123456789
            return f'+98{digits}'
        elif digits.startswith('0') and len(digits) == 11:
            # 09123456789 -> +989123456789
            return f'+98{digits[1:]}'
        elif digits.startswith('+') and re.match(r'^\+\d{10,15}$', v):
            # فرمت بین‌المللی
            return v
        else:
            raise ValueError('فرمت شماره تلفن نامعتبر است')
    
    @validator('birth_date')
    def validate_birth_date(cls, v):
        """اعتبارسنجی تاریخ تولد"""
        if v:
            # حداقل سن ۱۳ سال
            min_age_date = datetime.now().date().replace(year=datetime.now().year - 13)
            # حداکثر سن ۱۲۰ سال
            max_age_date = datetime.now().date().replace(year=datetime.now().year - 120)
            
            if v > min_age_date:
                raise ValueError('حداقل سن باید ۱۳ سال باشد')
            if v < max_age_date:
                raise ValueError('تاریخ تولد نامعتبر است')
        
        return v
    
    @validator('timezone')
    def validate_timezone(cls, v):
        """اعتبارسنجی منطقه زمانی"""
        try:
            import pytz
            pytz.timezone(v)
            return v
        except:
            raise ValueError('منطقه زمانی نامعتبر است')
    
    class Config:
        use_enum_values = True
        validate_assignment = True
        anystr_strip_whitespace = True
        json_encoders = {
            datetime: lambda v: v.isoformat(),
            date: lambda v: v.isoformat()
        }
        
        schema_extra = {
            "example": {
                "name": "علی محمدی",
                "email": "ali.mohammadi@example.com",
                "phone": "+989123456789",
                "role": "user",
                "avatar_url": "https://example.com/avatar.jpg",
                "bio": "برنامه‌نویس پایتون",
                "gender": "male",
                "birth_date": "1990-01-15",
                "language": "fa",
                "timezone": "Asia/Tehran",
                "notification_preference": "important"
            }
        }


# ==================== Create Models ====================

class UserCreate(UserBase):
    """
    مدل ایجاد کاربر جدید با اعتبارسنجی‌های امنیتی
    """
    
    password: SecretStr = Field(
        ...,
        min_length=settings.PASSWORD_MIN_LENGTH,
        max_length=settings.PASSWORD_MAX_LENGTH,
        description="رمز عبور قوی",
        example="StrongPass123!"
    )
    
    confirm_password: SecretStr = Field(
        ...,
        description="تکرار رمز عبور",
        example="StrongPass123!"
    )
    
    accept_terms: bool = Field(
        ...,
        description="پذیرش قوانین و مقررات",
        example=True
    )
    
    marketing_consent: bool = Field(
        default=False,
        description="رضایت برای دریافت اخبار و پیشنهادات"
    )
    
    @root_validator
    def validate_registration_data(cls, values):
        """اعتبارسنجی جامع داده‌های ثبت‌نام"""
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
        
        # بررسی پذیرش قوانین
        if not values.get('accept_terms'):
            raise ValueError('لطفا قوانین و مقررات را بپذیرید')
        
        # بررسی سن برای ثبت‌نام
        birth_date = values.get('birth_date')
        if birth_date:
            age = (datetime.now().date() - birth_date).days // 365
            if age < 13:
                raise ValueError('حداقل سن برای ثبت‌نام ۱۳ سال است')
        
        return values
    
    @staticmethod
    def _validate_password_strength(password: str):
        """اعتبارسنجی قدرت رمز عبور"""
        errors = []
        
        # طول
        if len(password) < settings.PASSWORD_MIN_LENGTH:
            errors.append(f"رمز عبور باید حداقل {settings.PASSWORD_MIN_LENGTH} کاراکتر باشد")
        
        # حروف بزرگ
        if not re.search(r'[A-Z]', password):
            errors.append("رمز عبور باید حداقل یک حرف بزرگ انگلیسی داشته باشد")
        
        # حروف کوچک
        if not re.search(r'[a-z]', password):
            errors.append("رمز عبور باید حداقل یک حرف کوچک انگلیسی داشته باشد")
        
        # اعداد
        if not re.search(r'\d', password):
            errors.append("رمز عبور باید حداقل یک عدد داشته باشد")
        
        # کاراکترهای خاص
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            errors.append("رمز عبور باید حداقل یک کاراکتر خاص داشته باشد")
        
        # عدم استفاده از اطلاعات شخصی
        name = "test_name"  # در واقعیت از values گرفته می‌شود
        email = "test@example.com"
        
        if name and name.lower() in password.lower():
            errors.append("رمز عبور نباید شامل نام شما باشد")
        
        if email and email.split('@')[0].lower() in password.lower():
            errors.append("رمز عبور نباید شامل نام کاربری شما باشد")
        
        # بررسی توالی
        if re.search(r'(.)\1{3,}', password):
            errors.append("رمز عبور نباید شامل توالی یکسان کاراکترها باشد")
        
        # بررسی توالی اعداد
        if re.search(r'(0123|1234|2345|3456|4567|5678|6789|7890)', password):
            errors.append("رمز عبور نباید شامل توالی اعداد باشد")
        
        # بررسی رمزهای عبور رایج
        common_passwords = [
            'password', '12345678', 'qwerty123', 'admin123',
            'welcome123', 'monkey123', 'dragon123', 'baseball123'
        ]
        if password.lower() in common_passwords:
            errors.append("لطفا از رمز عبور قوی‌تری استفاده کنید")
        
        if errors:
            raise ValueError("؛ ".join(errors))
    
    class Config:
        schema_extra = {
            "example": {
                **UserBase.Config.schema_extra["example"],
                "password": "StrongPass123!",
                "confirm_password": "StrongPass123!",
                "accept_terms": True,
                "marketing_consent": False
            }
        }


class BulkUserCreate(BaseModel):
    """مدل ایجاد دسته‌ای کاربران"""
    
    users: List[UserCreate] = Field(
        ...,
        max_items=100,
        description="لیست کاربران برای ایجاد دسته‌ای"
    )
    
    @validator('users')
    def validate_unique_emails(cls, v):
        """بررسی یکتایی ایمیل‌ها در درخواست"""
        emails = [user.email for user in v]
        if len(emails) != len(set(emails)):
            raise ValueError('ایمیل‌ها در درخواست تکراری هستند')
        return v


# ==================== Update Models ====================

class UserUpdate(BaseModel):
    """
    مدل به‌روزرسانی کاربر (PATCH)
    فقط فیلدهای ارسال‌شده آپدیت می‌شوند
    """
    
    name: Optional[constr(min_length=2, max_length=100)] = Field(
        None,
        description="نام و نام خانوادگی"
    )
    
    email: Optional[EmailStr] = Field(
        None,
        description="آدرس ایمیل جدید"
    )
    
    phone: Optional[constr(min_length=10, max_length=20)] = Field(
        None,
        description="شماره تلفن جدید"
    )
    
    role: Optional[UserRole] = Field(
        None,
        description="نقش جدید"
    )
    
    avatar_url: Optional[AnyHttpUrl] = Field(
        None,
        description="تصویر پروفایل جدید"
    )
    
    bio: Optional[constr(max_length=500)] = Field(
        None,
        description="توضیحات جدید"
    )
    
    gender: Optional[Gender] = Field(
        None,
        description="جنسیت"
    )
    
    birth_date: Optional[date] = Field(
        None,
        description="تاریخ تولد"
    )
    
    language: Optional[Language] = Field(
        None,
        description="زبان"
    )
    
    timezone: Optional[str] = Field(
        None,
        description="منطقه زمانی"
    )
    
    notification_preference: Optional[NotificationPreference] = Field(
        None,
        description="تنظیمات نوتیفیکیشن"
    )
    
    status: Optional[UserStatus] = Field(
        None,
        description="وضعیت کاربر"
    )
    
    is_active: Optional[bool] = Field(
        None,
        description="فعال/غیرفعال"
    )
    
    @root_validator(pre=True)
    def check_at_least_one_field(cls, values):
        """بررسی ارسال حداقل یک فیلد"""
        if not values:
            raise ValueError('حداقل یک فیلد برای به‌روزرسانی الزامی است')
        return values
    
    @validator('phone', pre=True, always=True)
    def validate_and_normalize_phone_update(cls, v):
        """اعتبارسنجی تلفن در به‌روزرسانی"""
        if v is None:
            return None
        return UserBase.validate_and_normalize_phone(v)
    
    class Config:
        use_enum_values = True
        validate_assignment = True
        anystr_strip_whitespace = True
        extra = 'ignore'  # نادیده گرفتن فیلدهای اضافی
        
        schema_extra = {
            "example": {
                "name": "علی محمدی جدید",
                "bio": "توسعه‌دهنده ارشد",
                "language": "en",
                "notification_preference": "all"
            }
        }


class UserProfileUpdate(BaseModel):
    """مدل به‌روزرسانی پروفایل (برای کاربران معمولی)"""
    
    name: Optional[constr(min_length=2, max_length=100)] = None
    avatar_url: Optional[AnyHttpUrl] = None
    bio: Optional[constr(max_length=500)] = None
    gender: Optional[Gender] = None
    birth_date: Optional[date] = None
    language: Optional[Language] = None
    timezone: Optional[str] = None
    notification_preference: Optional[NotificationPreference] = None


# ==================== Read Models ====================

class UserRead(BaseModel):
    """
    مدل خواندن اطلاعات کاربر برای API Responses
    """
    
    id: int = Field(..., description="شناسه یکتای کاربر")
    uuid: UUID = Field(..., description="شناسه جهانی یکتا")
    name: str = Field(..., description="نام کامل")
    email: EmailStr = Field(..., description="ایمیل")
    phone: Optional[str] = Field(None, description="تلفن")
    role: UserRole = Field(..., description="نقش")
    
    avatar_url: Optional[AnyHttpUrl] = Field(None, description="آواتار")
    bio: Optional[str] = Field(None, description="درباره")
    gender: Optional[Gender] = Field(None, description="جنسیت")
    birth_date: Optional[date] = Field(None, description="تاریخ تولد")
    language: Language = Field(..., description="زبان")
    timezone: str = Field(..., description="منطقه زمانی")
    
    status: UserStatus = Field(..., description="وضعیت")
    is_active: bool = Field(..., description="فعال")
    email_verified: bool = Field(..., description="تأیید ایمیل")
    phone_verified: bool = Field(..., description="تأیید تلفن")
    two_factor_enabled: bool = Field(..., description="فعال‌سازی دو مرحله‌ای")
    
    created_at: datetime = Field(..., description="تاریخ ایجاد")
    updated_at: datetime = Field(..., description="آخرین به‌روزرسانی")
    last_login_at: Optional[datetime] = Field(None, description="آخرین ورود")
    last_active_at: Optional[datetime] = Field(None, description="آخرین فعالیت")
    email_verified_at: Optional[datetime] = Field(None, description="تاریخ تأیید ایمیل")
    phone_verified_at: Optional[datetime] = Field(None, description="تاریخ تأیید تلفن")
    
    login_count: int = Field(..., description="تعداد دفعات ورود")
    failed_login_attempts: int = Field(..., description="تلاش‌های ناموفق")
    password_changed_at: Optional[datetime] = Field(None, description="آخرین تغییر رمز")
    
    metadata: Optional[Dict[str, Any]] = Field(
        default_factory=dict,
        description="اطلاعات اضافی"
    )
    
    class Config:
        orm_mode = True
        use_enum_values = True
        json_encoders = {
            datetime: lambda v: v.isoformat(),
            date: lambda v: v.isoformat(),
            UUID: lambda v: str(v)
        }
        
        schema_extra = {
            "example": {
                "id": 1,
                "uuid": "123e4567-e89b-12d3-a456-426614174000",
                "name": "علی محمدی",
                "email": "ali.mohammadi@example.com",
                "phone": "+989123456789",
                "role": "user",
                "avatar_url": "https://example.com/avatar.jpg",
                "bio": "برنامه‌نویس پایتون",
                "gender": "male",
                "birth_date": "1990-01-15",
                "language": "fa",
                "timezone": "Asia/Tehran",
                "status": "active",
                "is_active": True,
                "email_verified": True,
                "phone_verified": False,
                "two_factor_enabled": False,
                "created_at": "2024-01-01T10:00:00",
                "updated_at": "2024-01-01T12:00:00",
                "last_login_at": "2024-01-01T11:30:00",
                "last_active_at": "2024-01-01T11:45:00",
                "email_verified_at": "2024-01-01T10:30:00",
                "phone_verified_at": None,
                "login_count": 5,
                "failed_login_attempts": 0,
                "password_changed_at": "2024-01-01T10:00:00",
                "metadata": {"department": "IT", "employee_id": "EMP001"}
            }
        }


class UserPublic(BaseModel):
    """اطلاعات عمومی کاربر (برای نمایش به دیگران)"""
    
    id: int
    uuid: UUID
    name: str
    avatar_url: Optional[AnyHttpUrl]
    bio: Optional[str]
    role: UserRole
    created_at: datetime
    
    class Config:
        orm_mode = True
        json_encoders = {
            datetime: lambda v: v.isoformat(),
            UUID: lambda v: str(v)
        }


class UserMinimal(BaseModel):
    """اطلاعات حداقلی کاربر"""
    
    id: int
    name: str
    email: str
    avatar_url: Optional[AnyHttpUrl]
    
    class Config:
        orm_mode = True


# ==================== Authentication Models ====================

class UserLogin(BaseModel):
    """مدل ورود کاربر"""
    
    email: EmailStr = Field(..., description="ایمیل")
    password: SecretStr = Field(..., description="رمز عبور")
    remember_me: bool = Field(default=False, description="به خاطر سپاری")
    device_id: Optional[str] = Field(None, description="شناسه دستگاه")
    device_name: Optional[str] = Field(None, description="نام دستگاه")
    
    @validator('device_id')
    def validate_device_id(cls, v):
        """اعتبارسنجی شناسه دستگاه"""
        if v and len(v) > 100:
            raise ValueError('شناسه دستگاه نباید بیش از ۱۰۰ کاراکتر باشد')
        return v


class UserLogin2FA(BaseModel):
    """مدل ورود با دو مرحله‌ای"""
    
    email: EmailStr
    password: SecretStr
    totp_code: constr(min_length=6, max_length=6, pattern=r'^\d{6}$')
    device_id: Optional[str] = None


class TokenResponse(BaseModel):
    """پاسخ توکن JWT"""
    
    access_token: str = Field(..., description="توکن دسترسی")
    token_type: str = Field(default="bearer", description="نوع توکن")
    expires_in: int = Field(..., description="زمان انقضا به ثانیه")
    expires_at: datetime = Field(..., description="زمان انقضا")
    
    refresh_token: Optional[str] = Field(None, description="توکن تجدید")
    refresh_token_expires_in: Optional[int] = Field(None, description="انقضای توکن تجدید")
    
    user: UserRead = Field(..., description="اطلاعات کاربر")
    
    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }
        
        schema_extra = {
            "example": {
                "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
                "token_type": "bearer",
                "expires_in": 1800,
                "expires_at": "2024-01-01T12:30:00",
                "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
                "refresh_token_expires_in": 604800,
                "user": UserRead.Config.schema_extra["example"]
            }
        }


# ==================== Password Management ====================

class UserChangePassword(BaseModel):
    """مدل تغییر رمز عبور"""
    
    current_password: SecretStr = Field(..., description="رمز عبور فعلی")
    new_password: SecretStr = Field(
        ...,
        min_length=settings.PASSWORD_MIN_LENGTH,
        max_length=settings.PASSWORD_MAX_LENGTH,
        description="رمز عبور جدید"
    )
    confirm_new_password: SecretStr = Field(..., description="تکرار رمز جدید")
    
    @root_validator
    def validate_password_change(cls, values):
        current = values.get('current_password')
        new = values.get('new_password')
        confirm = values.get('confirm_new_password')
        
        if not all([current, new, confirm]):
            raise ValueError('تمام فیلدهای رمز عبور الزامی هستند')
        
        c = current.get_secret_value()
        n = new.get_secret_value()
        cn = confirm.get_secret_value()
        
        # بررسی تطابق
        if n != cn:
            raise ValueError('رمز عبور جدید و تکرار آن مطابقت ندارند')
        
        # بررسی تفاوت با رمز فعلی
        if n == c:
            raise ValueError('رمز عبور جدید باید با رمز فعلی متفاوت باشد')
        
        # بررسی قدرت رمز عبور
        UserCreate._validate_password_strength(n)
        
        return values


class UserResetPasswordRequest(BaseModel):
    """درخواست بازنشانی رمز عبور"""
    
    email: EmailStr = Field(..., description="ایمیل کاربر")
    
    @validator('email')
    def normalize_email(cls, v):
        """نرمال‌سازی ایمیل"""
        return v.strip().lower()


class UserResetPassword(BaseModel):
    """بازنشانی رمز عبور"""
    
    token: str = Field(..., description="توکن بازنشانی")
    new_password: SecretStr = Field(
        ...,
        min_length=settings.PASSWORD_MIN_LENGTH,
        max_length=settings.PASSWORD_MAX_LENGTH,
        description="رمز عبور جدید"
    )
    confirm_new_password: SecretStr = Field(..., description="تکرار رمز جدید")
    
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


# ==================== Verification Models ====================

class EmailVerificationRequest(BaseModel):
    """درخواست تأیید ایمیل"""
    
    email: EmailStr


class EmailVerification(BaseModel):
    """تأیید ایمیل"""
    
    token: str = Field(..., description="توکن تأیید")


class PhoneVerificationRequest(BaseModel):
    """درخواست تأیید تلفن"""
    
    phone: str = Field(..., description="شماره تلفن")
    
    @validator('phone')
    def validate_phone(cls, v):
        return UserBase.validate_and_normalize_phone(v)


class PhoneVerification(BaseModel):
    """تأیید تلفن با کد"""
    
    phone: str
    code: constr(min_length=6, max_length=6, pattern=r'^\d{6}$')


# ==================== Two-Factor Authentication ====================

class TwoFactorSetupRequest(BaseModel):
    """درخواست فعال‌سازی دو مرحله‌ای"""
    
    password: SecretStr = Field(..., description="رمز عبور برای تأیید")


class TwoFactorSetupResponse(BaseModel):
    """پاسخ فعال‌سازی دو مرحله‌ای"""
    
    secret: str = Field(..., description="کلید مخفی")
    provisioning_uri: str = Field(..., description="لینک QR code")
    backup_codes: List[str] = Field(..., description="کدهای پشتیبان")


class TwoFactorVerify(BaseModel):
    """تأیید کد دو مرحله‌ای"""
    
    code: constr(min_length=6, max_length=6, pattern=r'^\d{6}$')
    backup_code: Optional[str] = Field(None, description="کد پشتیبان (اختیاری)")


class TwoFactorDisable(BaseModel):
    """غیرفعال کردن دو مرحله‌ای"""
    
    password: SecretStr = Field(..., description="رمز عبور برای تأیید")


# ==================== Filter & Search Models ====================

class UserFilter(BaseModel):
    """فیلترهای جستجوی کاربران"""
    
    name: Optional[str] = Field(None, description="جستجو در نام")
    email: Optional[str] = Field(None, description="جستجو در ایمیل")
    phone: Optional[str] = Field(None, description="جستجو در تلفن")
    
    role: Optional[UserRole] = Field(None, description="نقش")
    status: Optional[UserStatus] = Field(None, description="وضعیت")
    gender: Optional[Gender] = Field(None, description="جنسیت")
    language: Optional[Language] = Field(None, description="زبان")
    
    email_verified: Optional[bool] = Field(None, description="تأیید ایمیل")
    phone_verified: Optional[bool] = Field(None, description="تأیید تلفن")
    two_factor_enabled: Optional[bool] = Field(None, description="دو مرحله‌ای")
    is_active: Optional[bool] = Field(None, description="فعال")
    
    created_after: Optional[datetime] = Field(None, description="ایجاد پس از")
    created_before: Optional[datetime] = Field(None, description="ایجاد قبل از")
    updated_after: Optional[datetime] = Field(None, description="آپدیت پس از")
    updated_before: Optional[datetime] = Field(None, description="آپدیت قبل از")
    
    last_login_after: Optional[datetime] = Field(None, description="آخرین ورود پس از")
    last_login_before: Optional[datetime] = Field(None, description="آخرین ورود قبل از")
    
    min_login_count: Optional[conint(ge=0)] = Field(None, description="حداقل تعداد ورود")
    max_login_count: Optional[conint(ge=0)] = Field(None, description="حداکثر تعداد ورود")
    
    class Config:
        use_enum_values = True


class UserSort(str, Enum):
    """فیلدهای مرتب‌سازی کاربران"""
    NAME = "name"
    EMAIL = "email"
    ROLE = "role"
    CREATED_AT = "created_at"
    UPDATED_AT = "updated_at"
    LAST_LOGIN_AT = "last_login_at"
    LOGIN_COUNT = "login_count"


class UserSearch(BaseModel):
    """جستجوی پیشرفته کاربران"""
    
    query: str = Field(..., description="عبارت جستجو")
    fields: List[str] = Field(
        default=["name", "email", "phone", "bio"],
        description="فیلدهای جستجو"
    )
    
    @validator('fields')
    def validate_fields(cls, v):
        allowed_fields = ["name", "email", "phone", "bio"]
        for field in v:
            if field not in allowed_fields:
                raise ValueError(f'فیلد {field} برای جستجو مجاز نیست')
        return v


# ==================== List & Response Models ====================

class UserListResponse(BaseModel):
    """پاسخ لیست کاربران با صفحه‌بندی"""
    
    total: int = Field(..., description="تعداد کل کاربران")
    page: int = Field(..., description="شماره صفحه فعلی")
    per_page: int = Field(..., description="تعداد در هر صفحه")
    total_pages: int = Field(..., description="تعداد کل صفحات")
    
    has_next: bool = Field(..., description="صفحه بعدی وجود دارد")
    has_prev: bool = Field(..., description="صفحه قبلی وجود دارد")
    
    users: List[UserRead] = Field(..., description="لیست کاربران")
    
    class Config:
        schema_extra = {
            "example": {
                "total": 150,
                "page": 1,
                "per_page": 20,
                "total_pages": 8,
                "has_next": True,
                "has_prev": False,
                "users": [UserRead.Config.schema_extra["example"]]
            }
        }


class UserStatsResponse(BaseModel):
    """آمار کاربران"""
    
    total_users: int = Field(..., description="تعداد کل کاربران")
    active_users: int = Field(..., description="کاربران فعال")
    new_users_today: int = Field(..., description="کاربران جدید امروز")
    new_users_week: int = Field(..., description="کاربران جدید این هفته")
    new_users_month: int = Field(..., description="کاربران جدید این ماه")
    
    by_role: Dict[str, int] = Field(..., description="توزیع بر اساس نقش")
    by_status: Dict[str, int] = Field(..., description="توزیع بر اساس وضعیت")
    by_gender: Dict[str, int] = Field(..., description="توزیع بر اساس جنسیت")
    by_language: Dict[str, int] = Field(..., description="توزیع بر اساس زبان")
    
    verification_stats: Dict[str, int] = Field(
        ...,
        description="آمار تأیید",
        example={
            "email_verified": 100,
            "phone_verified": 80,
            "two_factor_enabled": 20
        }
    )


class ApiResponse(BaseModel):
    """پاسخ استاندارد API"""
    
    success: bool = Field(default=True, description="موفقیت آمیز")
    message: Optional[str] = Field(None, description="پیام")
    data: Optional[Union[Dict[str, Any], List[Any]]] = Field(None, description="داده‌ها")
    errors: Optional[List[str]] = Field(None, description="خطاها")
    warnings: Optional[List[str]] = Field(None, description="هشدارها")
    
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="زمان پاسخ")
    request_id: Optional[str] = Field(None, description="شناسه درخواست")
    version: str = Field(default="1.0", description="نسخه API")
    
    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }
        
        schema_extra = {
            "example": {
                "success": True,
                "message": "عملیات با موفقیت انجام شد",
                "data": {},
                "errors": None,
                "warnings": None,
                "timestamp": "2024-01-01T10:00:00",
                "request_id": "req_123456",
                "version": "1.0"
            }
        }


# ==================== Export & Import Models ====================

class UserExportRequest(BaseModel):
    """درخواست خروجی کاربران"""
    
    format: str = Field(default="json", pattern="^(json|csv|xlsx)$")
    fields: List[str] = Field(
        default=["id", "name", "email", "role", "created_at"],
        description="فیلدهای خروجی"
    )
    filter: Optional[UserFilter] = Field(None, description="فیلترها")


class UserImportRequest(BaseModel):
    """درخواست ورودی کاربران"""
    
    file_format: str = Field(default="json", pattern="^(json|csv|xlsx)$")
    file_content: str = Field(..., description="محتوای فایل (base64)")
    skip_duplicates: bool = Field(default=True, description="رد کردن تکراری‌ها")
    send_welcome_email: bool = Field(default=False, description="ارسال ایمیل خوش‌آمدگویی")


# ==================== Session & Device Models ====================

class UserSession(BaseModel):
    """اطلاعات session کاربر"""
    
    id: int
    user_id: int
    device_id: str
    device_name: Optional[str]
    ip_address: Optional[str]
    user_agent: Optional[str]
    location: Optional[str]
    is_current: bool
    created_at: datetime
    last_active_at: datetime
    expires_at: datetime
    
    class Config:
        orm_mode = True
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class UserSessionsResponse(BaseModel):
    """لیست session‌های کاربر"""
    
    sessions: List[UserSession]
    current_session_id: Optional[int]


class TerminateSessionRequest(BaseModel):
    """درخواست خاتمه session"""
    
    session_id: int
    password: Optional[SecretStr] = Field(
        None,
        description="رمز عبور برای تأیید (اختیاری)"
    )


# ==================== Webhook & Event Models ====================

class UserEvent(BaseModel):
    """رویداد کاربر برای webhook"""
    
    event_type: str = Field(..., description="نوع رویداد")
    user_id: int = Field(..., description="شناسه کاربر")
    user_email: EmailStr = Field(..., description="ایمیل کاربر")
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="زمان رویداد")
    data: Dict[str, Any] = Field(default_factory=dict, description="داده‌های رویداد")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="متادیتا")
    
    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }
        
        schema_extra = {
            "example": {
                "event_type": "user.created",
                "user_id": 1,
                "user_email": "ali.mohammadi@example.com",
                "timestamp": "2024-01-01T10:00:00",
                "data": {
                    "name": "علی محمدی",
                    "role": "user"
                },
                "metadata": {
                    "source": "api",
                    "ip_address": "192.168.1.1"
                }
            }
        }


# ==================== Permission & Role Models ====================

class Permission(BaseModel):
    """دسترسی"""
    
    id: str = Field(..., description="شناسه دسترسی")
    name: str = Field(..., description="نام دسترسی")
    description: Optional[str] = Field(None, description="توضیحات")
    category: str = Field(..., description="دسته‌بندی")


class RoleDetail(BaseModel):
    """جزئیات نقش"""
    
    name: str = Field(..., description="نام نقش")
    description: Optional[str] = Field(None, description="توضیحات")
    permissions: List[str] = Field(..., description="لیست دسترسی‌ها")
    is_system: bool = Field(default=False, description="نقش سیستمی")
    created_at: datetime = Field(..., description="تاریخ ایجاد")


class UserPermissionsResponse(BaseModel):
    """دسترسی‌های کاربر"""
    
    user_id: int
    role: str
    permissions: List[str]
    effective_permissions: Dict[str, bool] = Field(
        ...,
        description="دسترسی‌های مؤثر (با در نظر گرفتن inheritance)"
    )
