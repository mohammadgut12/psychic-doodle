# ============ Event Base Classes & Enums ============

class EventType(str, Enum):
    """انواع رویدادها"""
    USER_CREATED = "USER_CREATED"
    USER_UPDATED = "USER_UPDATED"
    USER_EMAIL_VERIFIED = "USER_EMAIL_VERIFIED"
    USER_SUSPENDED = "USER_SUSPENDED"
    USER_UNSUSPENDED = "USER_UNSUSPENDED"
    USER_PASSWORD_CHANGED = "USER_PASSWORD_CHANGED"
    USER_LOGGED_IN = "USER_LOGGED_IN"
    USER_DELETED = "USER_DELETED"


class UserRole(str, Enum):
    """نقش‌های کاربر"""
    SUPER_ADMIN = "SUPER_ADMIN"
    ADMIN = "ADMIN"
    MODERATOR = "MODERATOR"
    USER = "USER"
    GUEST = "GUEST"


class UserStatus(str, Enum):
    """وضعیت‌های کاربر"""
    PENDING_VERIFICATION = "PENDING_VERIFICATION"
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    DEACTIVATED = "DEACTIVATED"
    DELETED = "DELETED"


class SuspensionReason(str, Enum):
    """دلایل تعلیق"""
    SPAM = "SPAM"
    ABUSE = "ABUSE"
    TERMS_VIOLATION = "TERMS_VIOLATION"
    SECURITY_ISSUE = "SECURITY_ISSUE"
    MANUAL = "MANUAL"


class VerificationMethod(str, Enum):
    """روش‌های تایید"""
    EMAIL_LINK = "EMAIL_LINK"
    SMS_CODE = "SMS_CODE"
    ADMIN_MANUAL = "ADMIN_MANUAL"


# ============ Domain Event Base Class ============
@dataclass
class DomainEvent(ABC):
    """کلاس پایه رویداد دامنه"""
    
    event_id: uuid.UUID = field(default_factory=uuid.uuid4)
    occurred_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    aggregate_id: Optional[uuid.UUID] = None
    event_type: str = field(init=False)
    version: int = 1
    source: str = "system"
    severity: str = "INFO"
    
    def __post_init__(self):
        self.event_type = self.__class__.__name__
    
    @abstractmethod
    def to_dict(self) -> Dict[str, Any]:
        """تبدیل به دیکشنری"""
        pass
    
    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(id={self.event_id}, occurred_at={self.occurred_at})"


# ============ User Domain Events ============

@dataclass
class UserCreated(DomainEvent):
    """رویداد ایجاد کاربر"""
    
    user_id: uuid.UUID
    email: str
    username: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    role: UserRole = UserRole.USER
    status: UserStatus = UserStatus.PENDING_VERIFICATION
    
    def __post_init__(self):
        super().__post_init__()
        self.aggregate_id = self.user_id
        self.source = "user_service"
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "occurred_at": self.occurred_at.isoformat(),
            "user_id": str(self.user_id),
            "email": self.email,
            "username": self.username,
            "first_name": self.first_name,
            "last_name": self.last_name,
            "role": str(self.role),
            "status": str(self.status),
            "version": self.version
        }


@dataclass
class UserUpdated(DomainEvent):
    """رویداد به‌روزرسانی کاربر"""
    
    user_id: uuid.UUID
    updated_by: uuid.UUID
    reason: str
    _changes: List[Tuple[str, Any, Any]] = field(default_factory=list, init=False)
    
    def __post_init__(self):
        super().__post_init__()
        self.aggregate_id = self.user_id
        self.source = "user_service"
        self.severity = "INFO"
    
    def add_change(self, field: str, old_value: Any, new_value: Any) -> None:
        """افزودن تغییر"""
        self._changes.append((field, old_value, new_value))
    
    def get_changes(self) -> List[Dict[str, Any]]:
        """دریافت لیست تغییرات"""
        return [
            {
                "field": field,
                "old_value": old_value,
                "new_value": new_value
            }
            for field, old_value, new_value in self._changes
        ]
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "occurred_at": self.occurred_at.isoformat(),
            "user_id": str(self.user_id),
            "updated_by": str(self.updated_by),
            "reason": self.reason,
            "changes": self.get_changes(),
            "version": self.version
        }


@dataclass
class UserEmailVerified(DomainEvent):
    """رویداد تایید ایمیل کاربر"""
    
    user_id: uuid.UUID
    verified_by: uuid.UUID
    verification_method: VerificationMethod
    verification_date: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def __post_init__(self):
        super().__post_init__()
        self.aggregate_id = self.user_id
        self.source = "auth_service"
        self.severity = "INFO"
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "occurred_at": self.occurred_at.isoformat(),
            "user_id": str(self.user_id),
            "verified_by": str(self.verified_by),
            "verification_method": str(self.verification_method),
            "verification_date": self.verification_date.isoformat(),
            "version": self.version
        }


@dataclass
class UserSuspended(DomainEvent):
    """رویداد تعلیق کاربر"""
    
    user_id: uuid.UUID
    reason: Union[str, SuspensionReason]
    suspended_by: uuid.UUID
    suspension_start: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    duration_days: Optional[int] = None
    suspension_end: Optional[datetime] = None
    notes: Optional[str] = None
    
    def __post_init__(self):
        super().__post_init__()
        self.aggregate_id = self.user_id
        self.source = "admin_service"
        self.severity = "WARNING"
        
        # محاسبه تاریخ پایان اگر duration مشخص باشد
        if self.duration_days:
            self.suspension_end = self.suspension_start + timedelta(days=self.duration_days)
    
    def is_temporary(self) -> bool:
        """آیا تعلیق موقتی است؟"""
        return self.duration_days is not None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "occurred_at": self.occurred_at.isoformat(),
            "user_id": str(self.user_id),
            "reason": str(self.reason),
            "suspended_by": str(self.suspended_by),
            "suspension_start": self.suspension_start.isoformat(),
            "duration_days": self.duration_days,
            "suspension_end": self.suspension_end.isoformat() if self.suspension_end else None,
            "notes": self.notes,
            "is_temporary": self.is_temporary(),
            "version": self.version
        }


@dataclass
class UserUnsuspended(DomainEvent):
    """رویداد لغو تعلیق کاربر"""
    
    user_id: uuid.UUID
    unsuspended_by: uuid.UUID
    reason: str
    unsuspended_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def __post_init__(self):
        super().__post_init__()
        self.aggregate_id = self.user_id
        self.source = "admin_service"
        self.severity = "INFO"
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "occurred_at": self.occurred_at.isoformat(),
            "user_id": str(self.user_id),
            "unsuspended_by": str(self.unsuspended_by),
            "reason": self.reason,
            "unsuspended_at": self.unsuspended_at.isoformat(),
            "version": self.version
        }


@dataclass
class UserPasswordChanged(DomainEvent):
    """رویداد تغییر رمز عبور کاربر"""
    
    user_id: uuid.UUID
    changed_by: uuid.UUID
    changed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    password_changed: bool = True
    
    def __post_init__(self):
        super().__post_init__()
        self.aggregate_id = self.user_id
        self.source = "auth_service"
        self.severity = "INFO"
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "occurred_at": self.occurred_at.isoformat(),
            "user_id": str(self.user_id),
            "changed_by": str(self.changed_by),
            "changed_at": self.changed_at.isoformat(),
            "version": self.version
        }


@dataclass
class UserLoggedIn(DomainEvent):
    """رویداد ورود کاربر"""
    
    user_id: uuid.UUID
    login_method: str = "password"
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    successful: bool = True
    failure_reason: Optional[str] = None
    
    def __post_init__(self):
        super().__post_init__()
        self.aggregate_id = self.user_id
        self.source = "auth_service"
        self.severity = "INFO"
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "occurred_at": self.occurred_at.isoformat(),
            "user_id": str(self.user_id),
            "login_method": self.login_method,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "successful": self.successful,
            "failure_reason": self.failure_reason,
            "version": self.version
        }


@dataclass
class UserDeleted(DomainEvent):
    """رویداد حذف کاربر"""
    
    user_id: uuid.UUID
    deleted_by: uuid.UUID
    reason: Optional[str] = None
    soft_delete: bool = True
    deleted_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def __post_init__(self):
        super().__post_init__()
        self.aggregate_id = self.user_id
        self.source = "user_service"
        self.severity = "WARNING"
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "occurred_at": self.occurred_at.isoformat(),
            "user_id": str(self.user_id),
            "deleted_by": str(self.deleted_by),
            "reason": self.reason,
            "soft_delete": self.soft_delete,
            "deleted_at": self.deleted_at.isoformat(),
            "version": self.version
        }


# ============ User Repository with Event Sourcing ============
class UserRepository:
    """Repository برای مدیریت کاربران با Event Sourcing"""
    
    def __init__(self, event_store: EventStore):
        self.event_store = event_store
        self._cache: Dict[uuid.UUID, UserAggregate] = {}
        self._cache_lock = asyncio.Lock()
        
        # ایجاد projection manager
        self.projection_manager = ProjectionManager(event_store)
        
        # ثبت projections
        self._register_projections()
    
    def _register_projections(self) -> None:
        """ثبت projections"""
        user_list_projection = UserListProjection()
        self.projection_manager.register_projection(user_list_projection)
        
        # بازسازی projections
        self.projection_manager.rebuild_projection("user_list")
    
    async def get(self, user_id: uuid.UUID) -> Optional[UserAggregate]:
        """دریافت کاربر"""
        # ابتدا از cache بررسی کن
        async with self._cache_lock:
            if user_id in self._cache:
                return self._cache[user_id]
        
        # اگر در cache نبود، از event store بخوان
        events = self.event_store.read_stream(user_id)
        
        if not events:
            return None
        
        # ایجاد aggregate از رویدادها
        aggregate = UserAggregate(user_id)
        aggregate.load_from_history(events)
        
        # ذخیره در cache
        async with self._cache_lock:
            self._cache[user_id] = aggregate
        
        return aggregate
    
    async def save(self, user: UserAggregate) -> None:
        """ذخیره کاربر"""
        uncommitted_events = user.uncommitted_changes
        
        if not uncommitted_events:
            return
        
        try:
            # ذخیره رویدادها در event store
            current_version = user.version - len(uncommitted_events)
            expected_version = current_version - 1 if current_version > 0 else 0
            
            new_version = self.event_store.append_to_stream(
                stream_id=user.id,
                events=uncommitted_events,
                expected_version=expected_version
            )
            
            # علامت‌گذاری رویدادها به عنوان ثبت شده
            user.mark_changes_as_committed()
            
            # به‌روزرسانی cache
            async with self._cache_lock:
                self._cache[user.id] = user
            
            logger.info(f"User {user.id} saved. New version: {new_version}")
            
        except ConcurrencyError as e:
            logger.error(f"Concurrency error while saving user {user.id}: {e}")
            raise
        except Exception as e:
            logger.error(f"Failed to save user {user.id}: {e}")
            raise EventStoreError(f"Failed to save user: {e}")
    
    async def create_user(
        self,
        email: str,
        username: str,
        first_name: Optional[str] = None,
        last_name: Optional[str] = None
    ) -> UserAggregate:
        """ایجاد کاربر جدید"""
        # بررسی تکراری نبودن email و username
        user_by_email = self.get_user_by_email(email)
        user_by_username = self.get_user_by_username(username)
        
        if user_by_email:
            raise ValueError(f"Email {email} already exists")
        if user_by_username:
            raise ValueError(f"Username {username} already exists")
        
        # ایجاد aggregate
        user = UserAggregate.create(
            email=email,
            username=username,
            first_name=first_name,
            last_name=last_name
        )
        
        # ذخیره
        await self.save(user)
        
        return user
    
    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        """دریافت کاربر بر اساس ایمیل"""
        projection_state = self.projection_manager.get_projection_state("user_list")
        return projection_state.get("by_email", {}).get(email)
    
    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        """دریافت کاربر بر اساس نام کاربری"""
        projection_state = self.projection_manager.get_projection_state("user_list")
        return projection_state.get("by_username", {}).get(username)
    
    def get_users_by_status(self, status: str) -> List[Dict[str, Any]]:
        """دریافت کاربران بر اساس وضعیت"""
        projection_state = self.projection_manager.get_projection_state("user_list")
        return projection_state.get("by_status", {}).get(status, [])
    
    def get_statistics(self) -> Dict[str, Any]:
        """دریافت آمار کاربران"""
        projection_state = self.projection_manager.get_projection_state("user_list")
        return projection_state.get("statistics", {})


# ============ User Service ============
class UserService:
    """سرویس کاربران"""
    
    def __init__(self, repository: UserRepository):
        self.repository = repository
        self.event_store = repository.event_store
    
    async def register_user(
        self,
        email: str,
        username: str,
        first_name: Optional[str] = None,
        last_name: Optional[str] = None
    ) -> Dict[str, Any]:
        """ثبت‌نام کاربر"""
        try:
            # ایجاد کاربر
            user = await self.repository.create_user(
                email=email,
                username=username,
                first_name=first_name,
                last_name=last_name
            )
            
            # لاگ
            logger.info(f"User registered: {user.id} - {email}")
            
            return {
                "success": True,
                "user_id": str(user.id),
                "email": email,
                "username": username,
                "status": UserStatus.PENDING_VERIFICATION.value
            }
            
        except ValueError as e:
            logger.warning(f"User registration failed: {e}")
            raise
        except Exception as e:
            logger.error(f"Unexpected error in user registration: {e}")
            raise
    
    async def verify_email(self, user_id: uuid.UUID) -> Dict[str, Any]:
        """تایید ایمیل کاربر"""
        try:
            user = await self.repository.get(user_id)
            if not user:
                raise ValueError(f"User {user_id} not found")
            
            user.verify_email()
            await self.repository.save(user)
            
            logger.info(f"Email verified for user: {user_id}")
            
            return {
                "success": True,
                "user_id": str(user_id),
                "email_verified": True
            }
            
        except Exception as e:
            logger.error(f"Email verification failed: {e}")
            raise
    
    async def update_profile(
        self,
        user_id: uuid.UUID,
        email: Optional[str] = None,
        username: Optional[str] = None,
        first_name: Optional[str] = None,
        last_name: Optional[str] = None
    ) -> Dict[str, Any]:
        """به‌روزرسانی پروفایل کاربر"""
        try:
            user = await self.repository.get(user_id)
            if not user:
                raise ValueError(f"User {user_id} not found")
            
            # بررسی تکراری نبودن
            if email:
                existing_user = self.repository.get_user_by_email(email)
                if existing_user and existing_user["id"] != str(user_id):
                    raise ValueError(f"Email {email} already exists")
            
            if username:
                existing_user = self.repository.get_user_by_username(username)
                if existing_user and existing_user["id"] != str(user_id):
                    raise ValueError(f"Username {username} already exists")
            
            # به‌روزرسانی
            user.update_profile(
                email=email,
                username=username,
                first_name=first_name,
                last_name=last_name
            )
            
            await self.repository.save(user)
            
            logger.info(f"Profile updated for user: {user_id}")
            
            return {
                "success": True,
                "user_id": str(user_id),
                "changes": {
                    "email": email,
                    "username": username,
                    "first_name": first_name,
                    "last_name": last_name
                }
            }
            
        except Exception as e:
            logger.error(f"Profile update failed: {e}")
            raise
    
    async def suspend_user(
        self,
        user_id: uuid.UUID,
        reason: str,
        suspended_by: uuid.UUID,
        duration_days: Optional[int] = None
    ) -> Dict[str, Any]:
        """تعلیق کاربر"""
        try:
            user = await self.repository.get(user_id)
            if not user:
                raise ValueError(f"User {user_id} not found")
            
            user.suspend(
                reason=reason,
                suspended_by=suspended_by,
                duration_days=duration_days
            )
            
            await self.repository.save(user)
            
            logger.warning(f"User suspended: {user_id} by {suspended_by}. Reason: {reason}")
            
            return {
                "success": True,
                "user_id": str(user_id),
                "suspended_by": str(suspended_by),
                "reason": reason,
                "duration_days": duration_days,
                "is_temporary": duration_days is not None
            }
            
        except Exception as e:
            logger.error(f"User suspension failed: {e}")
            raise
    
    async def get_user_history(self, user_id: uuid.UUID) -> List[Dict[str, Any]]:
        """دریافت تاریخچه کاربر"""
        try:
            events = self.event_store.read_stream(user_id)
            
            history = []
            for event in events:
                history.append({
                    "event_type": event.event_type,
                    "occurred_at": event.occurred_at.isoformat(),
                    "data": event.to_dict()
                })
            
            return history
            
        except Exception as e:
            logger.error(f"Failed to get user history: {e}")
            raise


# ============ WebSocket Subscription Handler ============
class EventSubscriptionHandler:
    """مدیریت اشتراک‌های WebSocket"""
    
    def __init__(self, event_store: EventStore):
        self.event_store = event_store
        self._connections: Dict[str, Any] = {}  # connection_id -> websocket
        self._connection_subscriptions: Dict[str, List[str]] = defaultdict(list)
        
    async def connect(self, websocket: Any, connection_id: str):
        """اتصال WebSocket جدید"""
        self._connections[connection_id] = websocket
        
        # ایجاد subscription برای تمام رویدادها
        subscription_id = self.event_store.subscribe_to_all(
            lambda event: self._broadcast_event(event, connection_id)
        )
        
        self._connection_subscriptions[connection_id].append(subscription_id)
        
        logger.info(f"WebSocket connected: {connection_id}")
        
        # ارسال پیام خوش‌آمد
        await self._send_message(connection_id, {
            "type": "connected",
            "connection_id": connection_id,
            "timestamp": datetime.now(timezone.utc).isoformat()
        })
    
    async def disconnect(self, connection_id: str):
        """قطع اتصال WebSocket"""
        # لغو اشتراک‌ها
        for subscription_id in self._connection_subscriptions.get(connection_id, []):
            self.event_store.unsubscribe(subscription_id)
        
        # حذف از connections
        if connection_id in self._connections:
            del self._connections[connection_id]
        
        # حذف از subscriptions
        if connection_id in self._connection_subscriptions:
            del self._connection_subscriptions[connection_id]
        
        logger.info(f"WebSocket disconnected: {connection_id}")
    
    async def _broadcast_event(self, event: DomainEvent, connection_id: str):
        """ارسال رویداد به اتصال خاص"""
        try:
            await self._send_message(connection_id, {
                "type": "event",
                "event_type": event.event_type,
                "data": event.to_dict(),
                "timestamp": datetime.now(timezone.utc).isoformat()
            })
        except Exception as e:
            logger.error(f"Failed to send event to {connection_id}: {e}")
    
    async def _send_message(self, connection_id: str, message: Dict[str, Any]):
        """ارسال پیام به WebSocket"""
        if connection_id in self._connections:
            websocket = self._connections[connection_id]
            try:
                await websocket.send_json(message)
            except Exception as e:
                logger.error(f"Failed to send message to {connection_id}: {e}")
                await self.disconnect(connection_id)


# ============ FastAPI Integration ============
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Depends
from pydantic import BaseModel, EmailStr, validator

app = FastAPI(title="Event Sourcing User Management API")

# Models
class RegisterUserRequest(BaseModel):
    email: EmailStr
    username: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    
    @validator('username')
    def validate_username(cls, v):
        if len(v) < 3:
            raise ValueError('Username must be at least 3 characters')
        if not v.replace('_', '').isalnum():
            raise ValueError('Username can only contain letters, numbers and underscores')
        return v

class UpdateProfileRequest(BaseModel):
    email: Optional[EmailStr] = None
    username: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None

class SuspendUserRequest(BaseModel):
    reason: str
    duration_days: Optional[int] = None

# Dependency
def get_user_service():
    """Dependency برای UserService"""
    event_store = EventStoreFactory.create_in_memory_store()
    repository = UserRepository(event_store)
    return UserService(repository)

# Routes
@app.post("/users/register")
async def register_user(
    request: RegisterUserRequest,
    service: UserService = Depends(get_user_service)
):
    """ثبت‌نام کاربر جدید"""
    try:
        result = await service.register_user(
            email=request.email,
            username=request.username,
            first_name=request.first_name,
            last_name=request.last_name
        )
        return result
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/users/{user_id}/verify-email")
async def verify_email(
    user_id: uuid.UUID,
    service: UserService = Depends(get_user_service)
):
    """تایید ایمیل کاربر"""
    try:
        result = await service.verify_email(user_id)
        return result
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.put("/users/{user_id}/profile")
async def update_profile(
    user_id: uuid.UUID,
    request: UpdateProfileRequest,
    service: UserService = Depends(get_user_service)
):
    """به‌روزرسانی پروفایل کاربر"""
    try:
        result = await service.update_profile(
            user_id=user_id,
            email=request.email,
            username=request.username,
            first_name=request.first_name,
            last_name=request.last_name
        )
        return result
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/users/{user_id}/history")
async def get_user_history(
    user_id: uuid.UUID,
    service: UserService = Depends(get_user_service)
):
    """دریافت تاریخچه کاربر"""
    try:
        history = await service.get_user_history(user_id)
        return {"user_id": str(user_id), "history": history}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# WebSocket endpoint
@app.websocket("/ws/events")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket برای دریافت رویدادها به صورت real-time"""
    await websocket.accept()
    
    # ایجاد handler
    event_store = EventStoreFactory.create_in_memory_store()
    handler = EventSubscriptionHandler(event_store)
    
    connection_id = str(uuid.uuid4())
    
    try:
        # اتصال
        await handler.connect(websocket, connection_id)
        
        # نگه داشتن اتصال
        while True:
            data = await websocket.receive_text()
            # پردازش پیام‌های دریافتی (مثلاً برای subscription‌های خاص)
            
    except WebSocketDisconnect:
        await handler.disconnect(connection_id)
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
        await handler.disconnect(connection_id)


# ============ Unit Tests ============
import pytest

class TestEventSourcingSystem:
    """تست سیستم Event Sourcing"""
    
    @pytest.fixture
    def event_store(self):
        return EventStoreFactory.create_in_memory_store()
    
    @pytest.fixture
    def repository(self, event_store):
        return UserRepository(event_store)
    
    @pytest.fixture
    def service(self, repository):
        return UserService(repository)
    
    @pytest.mark.asyncio
    async def test_user_creation(self, service):
        """تست ایجاد کاربر"""
        result = await service.register_user(
            email="test@example.com",
            username="testuser",
            first_name="Test",
            last_name="User"
        )
        
        assert result["success"] == True
        assert "user_id" in result
        assert result["email"] == "test@example.com"
    
    @pytest.mark.asyncio
    async def test_email_verification(self, service):
        """تست تایید ایمیل"""
        # اول کاربر ایجاد می‌کنیم
        user = await service.register_user(
            email="verify@example.com",
            username="verifyuser"
        )
        
        user_id = uuid.UUID(user["user_id"])
        
        # سپس ایمیل را تایید می‌کنیم
        result = await service.verify_email(user_id)
        
        assert result["success"] == True
        assert result["email_verified"] == True


# ============ Main Application ============
if __name__ == "__main__":
    print("=" * 80)
    print("EVENT SOURCING USER MANAGEMENT SYSTEM")
    print("=" * 80)
    
    import uvicorn
    
    print("\nStarting FastAPI server...")
    print("Available endpoints:")
    print("  - POST   /users/register")
    print("  - POST   /users/{user_id}/verify-email")
    print("  - PUT    /users/{user_id}/profile")
    print("  - GET    /users/{user_id}/history")
    print("  - WS     /ws/events")
    print("\nDocumentation: http://localhost:8000/docs")
    
    uvicorn.run(app, host="0.0.0.0", port=8000)