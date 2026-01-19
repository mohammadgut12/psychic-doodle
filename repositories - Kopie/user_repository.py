from typing import Optional, List, Tuple, Dict, Any, Union
from datetime import datetime, timedelta
from contextlib import contextmanager
import logging

from sqlmodel import Session, select, func, desc, asc, and_, or_, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError, OperationalError, NoResultFound
from sqlalchemy.orm import Query, joinedload

from core.models.user import User
from core.schemas.user import UserFilter, UserSort, UserStatus
from core.exceptions import (
    NotFoundError, 
    ConflictError, 
    DatabaseError, 
    ValidationError,
    BusinessRuleError
)

logger = logging.getLogger(__name__)


class UserRepository:
    """
    Repository پیشرفته برای مدیریت کاربران با قابلیت‌های:
    - Optimistic/Pessimistic Locking
    - Advanced Query Optimization
    - Bulk Operations
    - Caching Strategies
    - Audit Logging
    - Data Validation
    """
    
    def __init__(self, session: Session):
        self.session = session
        self._query_cache = {}  # برای caching کوئری‌های پرتکرار
    
    @contextmanager
    def transaction(self):
        """Context manager برای مدیریت transaction"""
        try:
            yield
            self.session.commit()
        except Exception as e:
            self.session.rollback()
            logger.error(f"Transaction failed: {str(e)}")
            raise
    
    # ==================== CRUD Operations ====================
    
    def create(self, user_data: Dict[str, Any], return_dict: bool = False) -> Union[User, Dict]:
        """ایجاد کاربر جدید با اعتبارسنجی و logging"""
        try:
            # اعتبارسنجی اولیه
            self._validate_user_data(user_data)
            
            # تنظیم مقادیر پیش‌فرض
            now = datetime.utcnow()
            defaults = {
                "created_at": now,
                "updated_at": now,
                "last_active_at": now,
                "is_active": True,
                "status": UserStatus.ACTIVE.value,
                "email_verified": False,
                "phone_verified": False,
                "two_factor_enabled": False,
                "login_count": 0,
                "failed_login_attempts": 0,
                "uuid": self._generate_uuid(),
            }
            
            user_data.update(defaults)
            
            # ایجاد object
            user = User(**user_data)
            
            # اعتبارسنجی business rules
            self._validate_business_rules(user)
            
            # ذخیره در دیتابیس
            self.session.add(user)
            self.session.flush()  # برای گرفتن ID
            
            # Log ایجاد
            self._log_operation("CREATE", user.id, user_data)
            
            # Commit نهایی
            self.session.commit()
            self.session.refresh(user)
            
            logger.info(f"User created successfully: {user.email}")
            
            return user.to_dict() if return_dict else user
            
        except IntegrityError as e:
            self.session.rollback()
            error_info = self._parse_integrity_error(e)
            raise ConflictError(**error_info)
            
        except SQLAlchemyError as e:
            self.session.rollback()
            logger.error(f"Database error in create: {str(e)}")
            raise DatabaseError(f"خطا در ایجاد کاربر: {str(e)}")
            
        except Exception as e:
            self.session.rollback()
            logger.error(f"Unexpected error in create: {str(e)}")
            raise
    
    def get_by_id(
        self, 
        user_id: int, 
        lock: bool = False,
        include_related: bool = False,
        cache_key: Optional[str] = None
    ) -> User:
        """دریافت کاربر بر اساس ID با قابلیت‌های پیشرفته"""
        try:
            # بررسی cache
            if cache_key and cache_key in self._query_cache:
                cached = self._query_cache[cache_key]
                if datetime.utcnow() - cached['timestamp'] < timedelta(minutes=5):
                    return cached['data']
            
            # ساخت query
            stmt = select(User).where(User.id == user_id)
            
            if lock:
                stmt = stmt.with_for_update()
            
            if include_related:
                # اگر relation‌های اضافی نیاز باشد
                stmt = stmt.options(joinedload(User.sessions))
            
            user = self.session.exec(stmt).first()
            
            if not user:
                raise NotFoundError(
                    message="کاربر یافت نشد",
                    entity="User",
                    identifier=user_id,
                    details={"user_id": user_id}
                )
            
            # ذخیره در cache
            if cache_key:
                self._query_cache[cache_key] = {
                    'data': user,
                    'timestamp': datetime.utcnow()
                }
            
            return user
            
        except NotFoundError:
            raise
        except SQLAlchemyError as e:
            logger.error(f"Database error in get_by_id: {str(e)}")
            raise DatabaseError(f"خطا در دریافت کاربر: {str(e)}")
    
    def get_by_email(
        self, 
        email: str, 
        include_inactive: bool = False,
        cache_key: Optional[str] = None
    ) -> User:
        """دریافت کاربر بر اساس ایمیل (case-insensitive)"""
        try:
            if cache_key and cache_key in self._query_cache:
                cached = self._query_cache[cache_key]
                if datetime.utcnow() - cached['timestamp'] < timedelta(minutes=5):
                    return cached['data']
            
            stmt = select(User).where(func.lower(User.email) == func.lower(email.strip()))
            
            if not include_inactive:
                stmt = stmt.where(User.is_active == True)
            
            user = self.session.exec(stmt).first()
            
            if not user:
                raise NotFoundError(
                    message="کاربر با این ایمیل یافت نشد",
                    entity="User",
                    identifier=email,
                    details={"email": email}
                )
            
            if cache_key:
                self._query_cache[cache_key] = {
                    'data': user,
                    'timestamp': datetime.utcnow()
                }
            
            return user
            
        except NotFoundError:
            raise
        except SQLAlchemyError as e:
            logger.error(f"Database error in get_by_email: {str(e)}")
            raise DatabaseError(f"خطا در جستجوی ایمیل: {str(e)}")
    
    def get_by_phone(self, phone: str, include_inactive: bool = False) -> User:
        """دریافت کاربر بر اساس شماره تلفن"""
        try:
            # نرمال‌سازی شماره تلفن
            normalized_phone = self._normalize_phone(phone)
            
            stmt = select(User).where(User.phone == normalized_phone)
            
            if not include_inactive:
                stmt = stmt.where(User.is_active == True)
            
            user = self.session.exec(stmt).first()
            
            if not user:
                raise NotFoundError(
                    message="کاربر با این شماره تلفن یافت نشد",
                    entity="User",
                    identifier=phone,
                    details={"phone": phone}
                )
            
            return user
            
        except NotFoundError:
            raise
        except SQLAlchemyError as e:
            logger.error(f"Database error in get_by_phone: {str(e)}")
            raise DatabaseError(f"خطا در جستجوی تلفن: {str(e)}")
    
    # ==================== List & Search Operations ====================
    
    def list(
        self,
        filter_params: Optional[UserFilter] = None,
        page: int = 1,
        per_page: int = 20,
        include_inactive: bool = False,
        sort_by: UserSort = UserSort.CREATED_AT,
        sort_order: str = "desc",
        return_dict: bool = False
    ) -> Tuple[List[Union[User, Dict]], Dict[str, Any]]:
        """لیست کاربران با فیلتر، صفحه‌بندی و مرتب‌سازی پیشرفته"""
        try:
            # ساخت conditions
            conditions = self._build_filter_conditions(filter_params, include_inactive)
            
            # ساخت query پایه
            stmt = select(User)
            
            if conditions:
                stmt = stmt.where(and_(*conditions))
            
            # تعداد کل
            count_stmt = select(func.count()).select_from(User)
            if conditions:
                count_stmt = count_stmt.where(and_(*conditions))
            
            total = self.session.exec(count_stmt).one()
            
            # مرتب‌سازی
            stmt = self._apply_sorting(stmt, sort_by, sort_order)
            
            # صفحه‌بندی
            offset = (page - 1) * per_page
            stmt = stmt.offset(offset).limit(per_page)
            
            # اجرای query
            users = self.session.exec(stmt).all()
            
            # pagination metadata
            metadata = {
                "total": total,
                "page": page,
                "per_page": per_page,
                "total_pages": (total + per_page - 1) // per_page,
                "has_next": page * per_page < total,
                "has_prev": page > 1,
                "sort_by": sort_by,
                "sort_order": sort_order
            }
            
            if return_dict:
                users = [user.to_dict() for user in users]
            
            return users, metadata
            
        except SQLAlchemyError as e:
            logger.error(f"Database error in list: {str(e)}")
            raise DatabaseError(f"خطا در لیست کاربران: {str(e)}")
    
    def search(
        self,
        query: str,
        fields: List[str] = None,
        limit: int = 50,
        include_inactive: bool = False
    ) -> List[User]:
        """جستجوی پیشرفته در کاربران"""
        try:
            if not query or len(query.strip()) < 2:
                return []
            
            search_term = f"%{query.strip()}%"
            conditions = []
            
            # فیلدهای پیش‌فرض
            default_fields = ["name", "email", "phone", "bio"]
            search_fields = fields or default_fields
            
            # ساخت conditions برای هر فیلد
            for field in search_fields:
                if hasattr(User, field):
                    column = getattr(User, field)
                    if field in ["name", "email", "bio"]:
                        conditions.append(column.ilike(search_term))
                    else:
                        conditions.append(column.like(search_term))
            
            if not conditions:
                return []
            
            stmt = select(User).where(or_(*conditions))
            
            if not include_inactive:
                stmt = stmt.where(User.is_active == True)
            
            stmt = stmt.limit(limit)
            
            users = self.session.exec(stmt).all()
            return users
            
        except SQLAlchemyError as e:
            logger.error(f"Database error in search: {str(e)}")
            raise DatabaseError(f"خطا در جستجوی کاربران: {str(e)}")
    
    # ==================== Update Operations ====================
    
    def update(
        self,
        user_id: int,
        update_data: Dict[str, Any],
        validate_business_rules: bool = True,
        return_dict: bool = False
    ) -> Union[User, Dict]:
        """به‌روزرسانی کاربر با optimistic locking و validation"""
        try:
            with self.transaction():
                # دریافت کاربر با lock
                user = self.get_by_id(user_id, lock=True)
                
                # ذخیره مقادیر قدیمی برای audit
                old_values = self._get_changed_values(user, update_data)
                
                # اعتبارسنجی داده‌ها
                self._validate_update_data(update_data)
                
                # اعمال تغییرات
                for key, value in update_data.items():
                    if hasattr(user, key) and value is not None:
                        setattr(user, key, value)
                
                # بروزرسانی timestamp
                user.updated_at = datetime.utcnow()
                
                # اعتبارسنجی business rules
                if validate_business_rules:
                    self._validate_business_rules(user)
                
                # Log تغییرات
                if old_values:
                    self._log_operation("UPDATE", user_id, {
                        "old_values": old_values,
                        "new_values": update_data
                    })
                
                self.session.flush()
                
                logger.info(f"User updated successfully: {user_id}")
                
                return user.to_dict() if return_dict else user
                
        except IntegrityError as e:
            error_info = self._parse_integrity_error(e)
            raise ConflictError(**error_info)
            
        except SQLAlchemyError as e:
            logger.error(f"Database error in update: {str(e)}")
            raise DatabaseError(f"خطا در به‌روزرسانی کاربر: {str(e)}")
    
    def partial_update(
        self,
        user_id: int,
        update_data: Dict[str, Any],
        **kwargs
    ) -> Union[User, Dict]:
        """به‌روزرسانی جزئی - فقط فیلدهای ارسال شده"""
        # فیلتر کردن None values
        filtered_data = {
            k: v for k, v in update_data.items() 
            if v is not None and hasattr(User, k)
        }
        
        if not filtered_data:
            raise ValidationError("هیچ داده‌ای برای به‌روزرسانی ارسال نشده است")
        
        return self.update(user_id, filtered_data, **kwargs)
    
    # ==================== Delete Operations ====================
    
    def delete(
        self,
        user_id: int,
        soft_delete: bool = True,
        delete_reason: str = "user_request"
    ) -> bool:
        """حذف کاربر (soft/hard delete)"""
        try:
            with self.transaction():
                user = self.get_by_id(user_id, lock=True)
                
                if soft_delete:
                    # Soft delete
                    user.is_active = False
                    user.status = UserStatus.DELETED.value
                    user.deleted_at = datetime.utcnow()
                    user.deleted_reason = delete_reason
                    
                    # باطل کردن session‌ها
                    self._invalidate_user_sessions(user_id)
                    
                    logger.info(f"User soft deleted: {user_id}, reason: {delete_reason}")
                    
                else:
                    # Hard delete - فقط در شرایط خاص
                    if user.role == "admin":
                        admin_count = self.count_by_role("admin")
                        if admin_count <= 1:
                            raise BusinessRuleError("نمی‌توان آخرین مدیر سیستم را حذف کرد")
                    
                    self.session.delete(user)
                    logger.warning(f"User hard deleted: {user_id}, reason: {delete_reason}")
                
                # Log عملیات
                self._log_operation(
                    "SOFT_DELETE" if soft_delete else "HARD_DELETE",
                    user_id,
                    {"reason": delete_reason}
                )
                
                return True
                
        except (BusinessRuleError, ValidationError):
            raise
        except SQLAlchemyError as e:
            logger.error(f"Database error in delete: {str(e)}")
            raise DatabaseError(f"خطا در حذف کاربر: {str(e)}")
    
    def restore(self, user_id: int) -> User:
        """بازیابی کاربر soft-deleted شده"""
        try:
            with self.transaction():
                user = self.get_by_id(user_id, lock=True)
                
                if user.is_active:
                    raise BusinessRuleError("کاربر در حال حاضر فعال است")
                
                user.is_active = True
                user.status = UserStatus.ACTIVE.value
                user.deleted_at = None
                user.deleted_reason = None
                user.updated_at = datetime.utcnow()
                
                self._log_operation("RESTORE", user_id, {})
                
                logger.info(f"User restored: {user_id}")
                
                return user
                
        except SQLAlchemyError as e:
            logger.error(f"Database error in restore: {str(e)}")
            raise DatabaseError(f"خطا در بازیابی کاربر: {str(e)}")
    
    # ==================== Bulk Operations ====================
    
    def bulk_create(self, users_data: List[Dict[str, Any]]) -> List[User]:
        """ایجاد دسته‌ای کاربران"""
        try:
            with self.transaction():
                users = []
                now = datetime.utcnow()
                
                for user_data in users_data:
                    # تنظیم مقادیر پیش‌فرض
                    user_data.update({
                        "created_at": now,
                        "updated_at": now,
                        "is_active": True,
                        "uuid": self._generate_uuid(),
                    })
                    
                    user = User(**user_data)
                    self.session.add(user)
                    users.append(user)
                
                self.session.flush()
                
                # Log عملیات
                self._log_operation("BULK_CREATE", None, {
                    "count": len(users),
                    "emails": [u.email for u in users]
                })
                
                logger.info(f"Bulk created {len(users)} users")
                
                return users
                
        except IntegrityError as e:
            error_info = self._parse_integrity_error(e)
            raise ConflictError(**error_info)
            
        except SQLAlchemyError as e:
            logger.error(f"Database error in bulk_create: {str(e)}")
            raise DatabaseError(f"خطا در ایجاد دسته‌ای کاربران: {str(e)}")
    
    def bulk_update(
        self,
        user_ids: List[int],
        update_data: Dict[str, Any]
    ) -> int:
        """به‌روزرسانی دسته‌ای کاربران"""
        try:
            with self.transaction():
                stmt = (
                    text("""
                    UPDATE users 
                    SET {set_clause}, updated_at = :updated_at
                    WHERE id IN :user_ids AND is_active = true
                    """).format(
                        set_clause=", ".join([f"{k} = :{k}" for k in update_data.keys()])
                    )
                )
                
                params = update_data.copy()
                params.update({
                    "updated_at": datetime.utcnow(),
                    "user_ids": tuple(user_ids)
                })
                
                result = self.session.exec(stmt, params)
                self.session.commit()
                
                affected_rows = result.rowcount
                
                self._log_operation("BULK_UPDATE", None, {
                    "count": affected_rows,
                    "user_ids": user_ids,
                    "updates": update_data
                })
                
                logger.info(f"Bulk updated {affected_rows} users")
                
                return affected_rows
                
        except SQLAlchemyError as e:
            logger.error(f"Database error in bulk_update: {str(e)}")
            raise DatabaseError(f"خطا در به‌روزرسانی دسته‌ای: {str(e)}")
    
    # ==================== Special Operations ====================
    
    def update_last_login(self, user_id: int, ip_address: str = None) -> None:
        """بروزرسانی آخرین زمان ورود"""
        try:
            update_data = {
                "last_login_at": datetime.utcnow(),
                "last_active_at": datetime.utcnow(),
                "login_count": User.login_count + 1,
                "failed_login_attempts": 0,  # ریست کردن تلاش‌های ناموفق
            }
            
            if ip_address:
                update_data["last_login_ip"] = ip_address
            
            self.partial_update(user_id, update_data, validate_business_rules=False)
            
        except SQLAlchemyError as e:
            logger.error(f"Database error in update_last_login: {str(e)}")
            # این خطا critical نیست، لاگ می‌کنیم اما exception نمی‌دهیم
    
    def increment_failed_attempts(self, user_id: int) -> Tuple[int, bool]:
        """افزایش شمارنده تلاش‌های ناموفق ورود"""
        try:
            user = self.get_by_id(user_id, lock=True)
            
            user.failed_login_attempts += 1
            user.updated_at = datetime.utcnow()
            
            # بررسی نیاز به قفل کردن حساب
            should_lock = user.failed_login_attempts >= 5
            
            if should_lock:
                user.is_active = False
                user.status = UserStatus.LOCKED.value
                user.locked_at = datetime.utcnow()
                
                self._log_operation("ACCOUNT_LOCKED", user_id, {
                    "reason": "too_many_failed_attempts",
                    "attempts": user.failed_login_attempts
                })
            
            self.session.commit()
            
            return user.failed_login_attempts, should_lock
            
        except SQLAlchemyError as e:
            self.session.rollback()
            logger.error(f"Database error in increment_failed_attempts: {str(e)}")
            raise DatabaseError(f"خطا در ثبت تلاش ناموفق: {str(e)}")
    
    def reset_failed_attempts(self, user_id: int) -> None:
        """ریست کردن شمارنده تلاش‌های ناموفق"""
        self.partial_update(user_id, {
            "failed_login_attempts": 0,
            "locked_at": None
        }, validate_business_rules=False)
    
    def verify_email(self, user_id: int) -> User:
        """تأیید ایمیل کاربر"""
        return self.partial_update(user_id, {
            "email_verified": True,
            "email_verified_at": datetime.utcnow()
        })
    
    def verify_phone(self, user_id: int) -> User:
        """تأیید شماره تلفن کاربر"""
        return self.partial_update(user_id, {
            "phone_verified": True,
            "phone_verified_at": datetime.utcnow()
        })
    
    def enable_2fa(self, user_id: int, secret: str) -> User:
        """فعال‌سازی دو مرحله‌ای"""
        return self.partial_update(user_id, {
            "two_factor_enabled": True,
            "two_factor_secret": secret,
            "two_factor_enabled_at": datetime.utcnow()
        })
    
    def disable_2fa(self, user_id: int) -> User:
        """غیرفعال‌سازی دو مرحله‌ای"""
        return self.partial_update(user_id, {
            "two_factor_enabled": False,
            "two_factor_secret": None,
            "two_factor_enabled_at": None
        })
    
    # ==================== Analytics & Reporting ====================
    
    def count_by_role(self, role: str) -> int:
        """تعداد کاربران بر اساس نقش"""
        try:
            stmt = select(func.count()).where(
                User.role == role,
                User.is_active == True
            )
            return self.session.exec(stmt).one()
        except SQLAlchemyError as e:
            logger.error(f"Database error in count_by_role: {str(e)}")
            raise DatabaseError(f"خطا در شمارش کاربران: {str(e)}")
    
    def get_stats(self) -> Dict[str, Any]:
        """آمار کاربران"""
        try:
            stats = {}
            
            # تعداد کل کاربران
            total_stmt = select(func.count()).select_from(User)
            stats['total'] = self.session.exec(total_stmt).one()
            
            # کاربران فعال
            active_stmt = select(func.count()).where(User.is_active == True)
            stats['active'] = self.session.exec(active_stmt).one()
            
            # کاربران جدید امروز
            today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
            new_today_stmt = select(func.count()).where(User.created_at >= today_start)
            stats['new_today'] = self.session.exec(new_today_stmt).one()
            
            # توزیع بر اساس نقش
            roles_stmt = select(User.role, func.count()).group_by(User.role)
            roles_result = self.session.exec(roles_stmt).all()
            stats['by_role'] = dict(roles_result)
            
            # تأیید ایمیل و تلفن
            email_verified_stmt = select(func.count()).where(User.email_verified == True)
            stats['email_verified'] = self.session.exec(email_verified_stmt).one()
            
            phone_verified_stmt = select(func.count()).where(User.phone_verified == True)
            stats['phone_verified'] = self.session.exec(phone_verified_stmt).one()
            
            return stats
            
        except SQLAlchemyError as e:
            logger.error(f"Database error in get_stats: {str(e)}")
            raise DatabaseError(f"خطا در دریافت آمار: {str(e)}")
    
    def get_active_users_since(self, since: datetime) -> List[User]:
        """کاربرانی که از زمان مشخصی فعالیت داشته‌اند"""
        try:
            stmt = select(User).where(
                User.last_active_at >= since,
                User.is_active == True
            ).order_by(desc(User.last_active_at))
            
            return self.session.exec(stmt).all()
            
        except SQLAlchemyError as e:
            logger.error(f"Database error in get_active_users_since: {str(e)}")
            raise DatabaseError(f"خطا در دریافت کاربران فعال: {str(e)}")
    
    # ==================== Helper Methods ====================
    
    def _build_filter_conditions(
        self, 
        filter_params: Optional[UserFilter], 
        include_inactive: bool
    ) -> List:
        """ساخت conditions برای فیلترها"""
        conditions = []
        
        if not include_inactive:
            conditions.append(User.is_active == True)
        
        if filter_params:
            # جستجوی متنی
            if filter_params.search_query:
                search_term = f"%{filter_params.search_query}%"
                conditions.append(or_(
                    User.name.ilike(search_term),
                    User.email.ilike(search_term),
                    User.phone.like(search_term)
                ))
            
            # فیلترهای خاص
            if filter_params.name:
                conditions.append(User.name.ilike(f"%{filter_params.name}%"))
            
            if filter_params.email:
                conditions.append(User.email.ilike(f"%{filter_params.email}%"))
            
            if filter_params.phone:
                conditions.append(User.phone.like(f"%{filter_params.phone}%"))
            
            if filter_params.role:
                conditions.append(User.role == filter_params.role)
            
            if filter_params.status:
                conditions.append(User.status == filter_params.status)
            
            if filter_params.email_verified is not None:
                conditions.append(User.email_verified == filter_params.email_verified)
            
            if filter_params.phone_verified is not None:
                conditions.append(User.phone_verified == filter_params.phone_verified)
            
            if filter_params.two_factor_enabled is not None:
                conditions.append(User.two_factor_enabled == filter_params.two_factor_enabled)
            
            if filter_params.is_active is not None:
                conditions.append(User.is_active == filter_params.is_active)
            
            # فیلترهای زمانی
            if filter_params.created_after:
                conditions.append(User.created_at >= filter_params.created_after)
            
            if filter_params.created_before:
                conditions.append(User.created_at <= filter_params.created_before)
            
            if filter_params.last_login_after:
                conditions.append(User.last_login_at >= filter_params.last_login_after)
            
            if filter_params.last_login_before:
                conditions.append(User.last_login_at <= filter_params.last_login_before)
        
        return conditions
    
    def _apply_sorting(self, stmt, sort_by: UserSort, sort_order: str):
        """اعمال مرتب‌سازی"""
        sort_column = getattr(User, sort_by.value, User.created_at)
        
        if sort_order.lower() == "desc":
            return stmt.order_by(desc(sort_column))
        else:
            return stmt.order_by(asc(sort_column))
    
    def _validate_user_data(self, user_data: Dict[str, Any]) -> None:
        """اعتبارسنجی داده‌های کاربر"""
        required_fields = ["name", "email", "password_hash"]
        
        for field in required_fields:
            if field not in user_data or not user_data[field]:
                raise ValidationError(f"فیلد {field} الزامی است")
        
        # اعتبارسنجی ایمیل
        email = user_data.get("email", "").strip().lower()
        if not email or "@" not in email:
            raise ValidationError("ایمیل معتبر نیست")
        
        # اعتبارسنجی تلفن (اگر وجود دارد)
        phone = user_data.get("phone")
        if phone and not self._is_valid_phone(phone):
            raise ValidationError("شماره تلفن معتبر نیست")
    
    def _validate_update_data(self, update_data: Dict[str, Any]) -> None:
        """اعتبارسنجی داده‌های به‌روزرسانی"""
        forbidden_fields = ["id", "uuid", "created_at", "deleted_at"]
        
        for field in forbidden_fields:
            if field in update_data:
                raise ValidationError(f"فیلد {field} قابل به‌روزرسانی نیست")
    
    def _validate_business_rules(self, user: User) -> None:
        """اعتبارسنجی business rules"""
        # بررسی age (اگر birth_date وجود دارد)
        if user.birth_date:
            age = (datetime.utcnow().date() - user.birth_date).days // 365
            if age < 13:
                raise BusinessRuleError("حداقل سن باید ۱۳ سال باشد")
        
        # بررسی نقش admin (فقط یک super admin وجود دارد)
        if user.role == "super_admin":
            existing_super_admin = self.session.exec(
                select(User).where(
                    User.role == "super_admin",
                    User.id != user.id if user.id else True
                )
            ).first()
            
            if existing_super_admin:
                raise BusinessRuleError("فقط یک super admin می‌تواند وجود داشته باشد")
    
    def _parse_integrity_error(self, error: IntegrityError) -> Dict[str, Any]:
        """پارس کردن خطای Integrity"""
        error_msg = str(error.orig).lower()
        
        if "email" in error_msg or "unique constraint" in error_msg and "email" in error_msg:
            return {
                "message": "این ایمیل قبلاً ثبت‌نام شده است",
                "field": "email",
                "value": None  # می‌تواند از error استخراج شود
            }
        elif "phone" in error_msg or "unique constraint" in error_msg and "phone" in error_msg:
            return {
                "message": "این شماره تلفن قبلاً ثبت‌نام شده است",
                "field": "phone",
                "value": None
            }
        else:
            return {
                "message": "خطای یکتایی در دیتابیس",
                "field": None,
                "value": None
            }
    
    def _get_changed_values(self, user: User, update_data: Dict[str, Any]) -> Dict[str, Any]:
        """تشخیص مقادیر تغییر کرده"""
        changed = {}
        
        for key, new_value in update_data.items():
            if hasattr(user, key):
                old_value = getattr(user, key)
                if old_value != new_value:
                    changed[key] = {"old": old_value, "new": new_value}
        
        return changed
    
    def _log_operation(self, operation: str, user_id: Optional[int], details: Dict[str, Any]):
        """لاگ عملیات (در production باید به جدول audit_logs ارسال شود)"""
        log_entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "operation": operation,
            "user_id": user_id,
            "details": details,
            "session_id": id(self.session)  # شناسه session برای ردیابی
        }
        
        # در اینجا باید به سیستم لاگینگ ارسال شود
        # برای نمونه فقط print می‌کنیم
        logger.info(f"Audit Log: {log_entry}")
    
    def _invalidate_user_sessions(self, user_id: int) -> None:
        """باطل کردن session‌های کاربر"""
        # در اینجا باید session‌های کاربر در Redis یا دیتابیس باطل شود
        # برای نمونه لاگ می‌کنیم
        logger.info(f"Invalidating sessions for user: {user_id}")
    
    def _generate_uuid(self) -> str:
        """تولید UUID"""
        import uuid
        return str(uuid.uuid4())
    
    def _normalize_phone(self, phone: str) -> str:
        """نرمال‌سازی شماره تلفن"""
        import re
        
        digits = re.sub(r'\D', '', phone)
        
        if digits.startswith('98') and len(digits) == 12:
            return f'+{digits}'
        elif digits.startswith('9') and len(digits) == 10:
            return f'+98{digits}'
        elif digits.startswith('0') and len(digits) == 11:
            return f'+98{digits[1:]}'
        else:
            return phone
    
    def _is_valid_phone(self, phone: str) -> bool:
        """اعتبارسنجی شماره تلفن"""
        import re
        
        normalized = self._normalize_phone(phone)
        return bool(re.match(r'^\+989\d{9}$', normalized))
    
    def clear_cache(self):
        """پاک کردن cache"""
        self._query_cache.clear()
        logger.info("Repository cache cleared")
