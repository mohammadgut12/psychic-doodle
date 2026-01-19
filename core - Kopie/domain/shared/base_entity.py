"""
Optimized Base Entity for Domain-Driven Design with Event Sourcing
No duplicate code, cleaner implementation
"""

from __future__ import annotations
from abc import ABC, abstractmethod
from contextlib import contextmanager
from datetime import datetime
from typing import Generic, TypeVar, List, Optional, Dict, Any, TYPE_CHECKING
from uuid import UUID, uuid4
import logging

if TYPE_CHECKING:
    from .base_event import DomainEvent

# Type variables
TId = TypeVar("TId", bound=object)

logger = logging.getLogger(__name__)


class DomainException(Exception):
    """Base domain exception"""
    pass


class EntityId:
    """Entity identifier base class"""
    
    __slots__ = ('_value',)
    
    def __init__(self, value: str | UUID):
        if not value:
            raise ValueError("EntityId value cannot be empty")
        self._value = str(value)
    
    @classmethod
    def generate(cls) -> EntityId:
        return cls(str(uuid4()))
    
    @property
    def value(self) -> str:
        return self._value
    
    def __eq__(self, other: object) -> bool:
        return isinstance(other, EntityId) and self._value == other._value
    
    def __hash__(self) -> int:
        return hash(self._value)
    
    def __str__(self) -> str:
        return self._value
    
    def __repr__(self) -> str:
        return f"{self.__class__.__name__}({self._value!r})"
    
    def to_dict(self) -> Dict[str, Any]:
        return {"value": self._value, "type": self.__class__.__name__}


class BaseEntity(ABC, Generic[TId]):
    """
    Optimized base entity class for DDD with Event Sourcing
    """
    
    __slots__ = (
        '_id', '_created_at', '_updated_at', '_version',
        '_uncommitted_events', '_is_deleted', '_in_batch_mode',
        '_batch_events', '_initialized'
    )
    
    def __init__(self, id: TId, created_at: Optional[datetime] = None):
        self._id = id
        self._created_at = created_at or datetime.utcnow()
        self._updated_at = self._created_at
        self._version = 0
        self._uncommitted_events: List[DomainEvent] = []
        self._is_deleted = False
        self._in_batch_mode = False
        self._batch_events: List[DomainEvent] = []
        self._initialized = True
    
    # ============ Property Accessors ============
    @property
    def id(self) -> TId:
        return self._id
    
    @property
    def created_at(self) -> datetime:
        return self._created_at
    
    @property
    def updated_at(self) -> datetime:
        return self._updated_at
    
    @property
    def version(self) -> int:
        return self._version
    
    @property
    def uncommitted_events(self) -> List[DomainEvent]:
        return self._uncommitted_events.copy()
    
    @property
    def is_deleted(self) -> bool:
        return self._is_deleted
    
    # ============ Event Application ============
    def apply_event(self, event: DomainEvent) -> None:
        """Apply domain event to entity"""
        # Handle batch mode
        if self._in_batch_mode:
            self._batch_events.append(event)
            return
        
        # Prepare and apply event
        self._prepare_event(event)
        self._execute_event_application(event)
    
    def _prepare_event(self, event: DomainEvent) -> None:
        """Prepare event before application"""
        event.entity_id = str(self.id)
        event.entity_type = self.__class__.__name__
        event.version = self._version + 1
        event.timestamp = datetime.utcnow()
    
    def _execute_event_application(self, event: DomainEvent) -> None:
        """Execute event application with proper error handling"""
        try:
            self._apply_event(event)
            self._version = event.version
            self._updated_at = event.timestamp
            self._uncommitted_events.append(event)
            self._after_event_applied(event)
            
            logger.info(f"Applied {event.event_type} to {self.__class__.__name__} {self.id}")
        except Exception as e:
            logger.error(f"Failed to apply event: {str(e)}")
            raise
    
    @abstractmethod
    def _apply_event(self, event: DomainEvent) -> None:
        """Apply event to entity state - must be implemented"""
        pass
    
    def _after_event_applied(self, event: DomainEvent) -> None:
        """Hook method after event application"""
        pass
    
    # ============ Batch Operations ============
    @contextmanager
    def batch_events(self):
        """Context manager for batch event processing"""
        self._enter_batch_mode()
        try:
            yield self
        finally:
            self._exit_batch_mode()
    
    def _enter_batch_mode(self):
        """Enter batch event mode"""
        self._in_batch_mode = True
        self._batch_events.clear()
    
    def _exit_batch_mode(self):
        """Exit batch mode and apply all batched events"""
        self._in_batch_mode = False
        
        if self._batch_events:
            for event in self._batch_events:
                self._prepare_event(event)
                self._execute_event_application(event)
            self._batch_events.clear()
    
    # ============ State Management ============
    def mark_as_deleted(self) -> None:
        """Mark entity as deleted"""
        self._is_deleted = True
        self._updated_at = datetime.utcnow()
    
    def restore(self) -> None:
        """Restore deleted entity"""
        self._is_deleted = False
        self._updated_at = datetime.utcnow()
    
    def mark_events_as_committed(self) -> None:
        """Mark all events as committed"""
        self._uncommitted_events.clear()
    
    def load_from_history(self, events: List[DomainEvent]) -> None:
        """Load entity from historical events"""
        for event in sorted(events, key=lambda e: e.version):
            self._apply_event(event)
            self._version = event.version
            
            if event.timestamp:
                if not self._created_at:
                    self._created_at = event.timestamp
                self._updated_at = event.timestamp
        
        self._uncommitted_events.clear()
    
    # ============ Validation ============
    def validate(self) -> List[str]:
        """Validate entity state"""
        errors = []
        
        # Basic validation
        if not bool(self.id):
            errors.append("ID is required")
        
        if self._created_at > datetime.utcnow():
            errors.append("Creation date cannot be in the future")
        
        if self._version < 0:
            errors.append("Version cannot be negative")
        
        # Entity-specific validation
        errors.extend(self._validate())
        
        return errors
    
    def _validate(self) -> List[str]:
        """Entity-specific validation - override in subclasses"""
        return []
    
    # ============ Serialization ============
    def to_dict(self) -> Dict[str, Any]:
        """Convert entity to dictionary"""
        return {
            "id": str(self.id),
            "created_at": self._created_at.isoformat(),
            "updated_at": self._updated_at.isoformat(),
            "version": self._version,
            "is_deleted": self._is_deleted,
            "entity_type": self.__class__.__name__
        }
    
    def create_snapshot(self) -> Dict[str, Any]:
        """Create entity snapshot"""
        return {
            'id': str(self.id),
            'state': self.to_dict(),
            'version': self._version,
            'timestamp': datetime.utcnow().isoformat(),
            'entity_type': self.__class__.__name__
        }
    
    # ============ Magic Methods ============
    def __eq__(self, other: object) -> bool:
        return isinstance(other, type(self)) and self.id == other.id
    
    def __hash__(self) -> int:
        return hash((type(self), self.id))
    
    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(id={self.id}, version={self.version})"
    
    def __str__(self) -> str:
        return f"{self.__class__.__name__} [{self.id}] v{self.version}"


class AggregateRoot(BaseEntity[TId]):
    """Aggregate root base class"""
    
    def _prepare_event(self, event: DomainEvent) -> None:
        """Override to set aggregate metadata"""
        super()._prepare_event(event)
        event.aggregate_id = str(self.id)
        event.aggregate_type = self.__class__.__name__


# ============ Example Implementation ============
if __name__ == "__main__":
    # Mock DomainEvent for demonstration
    class MockDomainEvent:
        def __init__(self, event_type: str):
            self.event_type = event_type
            self.entity_id = None
            self.entity_type = None
            self.aggregate_id = None
            self.aggregate_type = None
            self.version = 0
            self.timestamp = None
    
    # Example User entity
    class UserCreated(MockDomainEvent):
        def __init__(self, email: str):
            super().__init__("UserCreated")
            self.email = email
    
    class EmailChanged(MockDomainEvent):
        def __init__(self, new_email: str):
            super().__init__("EmailChanged")
            self.new_email = new_email
    
    class User(AggregateRoot[UserId]):
        def __init__(self, user_id: UserId, email: str):
            super().__init__(user_id)
            self._email = ""
            self._apply_event(UserCreated(email))
        
        def _apply_event(self, event: MockDomainEvent) -> None:
            if isinstance(event, UserCreated):
                self._email = event.email
            elif isinstance(event, EmailChanged):
                self._email = event.new_email
        
        def change_email(self, new_email: str) -> None:
            self.apply_event(EmailChanged(new_email))
        
        @property
        def email(self) -> str:
            return self._email
        
        def _validate(self) -> List[str]:
            errors = []
            if not self._email or "@" not in self._email:
                errors.append("Invalid email")
            return errors
    
    # Demonstration
    print("=== User Creation ===")
    user_id = UserId.generate()
    user = User(user_id, "john@example.com")
    
    print(f"User: {user}")
    print(f"Email: {user.email}")
    print(f"Version: {user.version}")
    
    print("\n=== Change Email ===")
    user.change_email("john.new@example.com")
    print(f"New email: {user.email}")
    print(f"New version: {user.version}")
    
    print("\n=== Batch Operations ===")
    with user.batch_events():
        user.change_email("email1@test.com")
        user.change_email("email2@test.com")
    
    print(f"Final email: {user.email}")
    print(f"Final version: {user.version}")
    
    print("\n=== Validation ===")
    print(f"Errors: {user.validate()}")
    
    print("\n=== Serialization ===")
    print(user.to_dict())