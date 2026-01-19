"""
Complete Integrated Event Sourcing and CQRS System for Large-Scale Applications.
Includes Event Store, Projections, Sagas, Command/Query Buses, and Advanced Features.
"""

from __future__ import annotations
import json
import asyncio
import threading
import time
import uuid
import hashlib
from dataclasses import dataclass, field, asdict, fields
from datetime import datetime, timedelta
from decimal import Decimal
from enum import Enum
from typing import (
    Any, Dict, List, Optional, Type, Callable, 
    Awaitable, Union, Generic, TypeVar, Protocol,
    runtime_checkable, cast, get_type_hints
)
from abc import ABC, abstractmethod
from contextlib import asynccontextmanager, contextmanager
import logging
import inspect
from functools import wraps, lru_cache
import pickle
import zlib
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor
from queue import Queue, PriorityQueue
import heapq
import weakref
from collections import defaultdict

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Type Variables
T = TypeVar('T')
E = TypeVar('E', bound=Exception)
CommandT = TypeVar('CommandT', bound='BaseCommand')
EventT = TypeVar('EventT', bound='DomainEvent')
AggregateT = TypeVar('AggregateT', bound='AggregateRoot')
QueryT = TypeVar('QueryT', bound='BaseQuery')
ResultT = TypeVar('ResultT')


# ============ CORE DOMAIN MODELS ============

class Message:
    """Base class for all messages (Commands, Events, Queries)."""
    
    def __init__(
        self,
        message_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        causation_id: Optional[str] = None,
        timestamp: Optional[datetime] = None,
        metadata: Optional[Dict[str, Any]] = None
    ):
        self.message_id = message_id or str(uuid.uuid4())
        self.correlation_id = correlation_id or self.message_id
        self.causation_id = causation_id
        self.timestamp = timestamp or datetime.utcnow()
        self.metadata = metadata or {}
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        data = {f.name: getattr(self, f.name) for f in fields(self) if f.init}
        data['message_type'] = self.__class__.__name__
        return data
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Message:
        """Create from dictionary."""
        kwargs = {k: v for k, v in data.items() if k in [f.name for f in fields(cls)]}
        return cls(**kwargs)


@dataclass
class DomainEvent(Message):
    """Base class for all domain events."""
    
    aggregate_id: str = ""
    aggregate_type: str = ""
    version: int = 0
    
    def __post_init__(self):
        """Set default values."""
        if not self.aggregate_type:
            self.aggregate_type = self.__class__.__name__.replace("Event", "")
    
    @classmethod
    def create(
        cls,
        aggregate_id: str,
        **kwargs
    ) -> DomainEvent:
        """Factory method to create domain event."""
        return cls(
            aggregate_id=aggregate_id,
            **kwargs
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        data = super().to_dict()
        data.update({
            'aggregate_id': self.aggregate_id,
            'aggregate_type': self.aggregate_type,
            'version': self.version,
        })
        return data


@dataclass
class BaseCommand(Message):
    """Base class for all commands."""
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        data = super().to_dict()
        return data


@dataclass  
class BaseQuery(Message):
    """Base class for all queries."""
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        data = super().to_dict()
        return data


# ============ REGISTRY PATTERN ============

class Registry:
    """Generic registry for classes."""
    
    def __init__(self):
        self._registry: Dict[str, Type] = {}
        self._reverse_registry: Dict[Type, str] = {}
    
    def register(self, name: str, cls: Type) -> None:
        """Register a class."""
        self._registry[name] = cls
        self._reverse_registry[cls] = name
    
    def get(self, name: str) -> Optional[Type]:
        """Get class by name."""
        return self._registry.get(name)
    
    def get_name(self, cls: Type) -> Optional[str]:
        """Get name by class."""
        return self._reverse_registry.get(cls)
    
    def clear(self) -> None:
        """Clear registry."""
        self._registry.clear()
        self._reverse_registry.clear()


# Global registries
event_registry = Registry()
command_registry = Registry()
query_registry = Registry()


def register_event(cls: Type[DomainEvent]) -> Type[DomainEvent]:
    """Decorator to register event classes."""
    event_registry.register(cls.__name__, cls)
    return cls


def register_command(cls: Type[BaseCommand]) -> Type[BaseCommand]:
    """Decorator to register command classes."""
    command_registry.register(cls.__name__, cls)
    return cls


def register_query(cls: Type[BaseQuery]) -> Type[BaseQuery]:
    """Decorator to register query classes."""
    query_registry.register(cls.__name__, cls)
    return cls


# ============ EVENT STORE ============

class EventStore(ABC):
    """Abstract base class for event stores."""
    
    @abstractmethod
    async def append(
        self,
        aggregate_id: str,
        events: List[DomainEvent],
        expected_version: Optional[int] = None
    ) -> List[int]:
        """Append events to aggregate stream."""
        pass
    
    @abstractmethod
    async def load(
        self,
        aggregate_id: str,
        from_version: int = 0,
        to_version: Optional[int] = None
    ) -> List[DomainEvent]:
        """Load events from aggregate stream."""
        pass
    
    @abstractmethod
    async def load_all(
        self,
        from_position: int = 0,
        limit: int = 1000
    ) -> List[DomainEvent]:
        """Load all events from store."""
        pass
    
    @abstractmethod
    async def subscribe(
        self,
        handler: Callable[[DomainEvent], Awaitable[None]],
        from_position: int = 0
    ) -> str:
        """Subscribe to all events."""
        pass
    
    @abstractmethod
    async def unsubscribe(self, subscription_id: str) -> bool:
        """Unsubscribe from events."""
        pass


class ConcurrencyError(Exception):
    """Raised when optimistic concurrency check fails."""
    pass


class InMemoryEventStore(EventStore):
    """In-memory implementation of event store."""
    
    def __init__(self):
        self._events: Dict[str, List[DomainEvent]] = defaultdict(list)
        self._global_events: List[DomainEvent] = []
        self._subscriptions: Dict[str, Callable[[DomainEvent], Awaitable[None]]] = {}
        self._lock = asyncio.Lock()
        self._next_subscription_id = 1
    
    async def append(
        self,
        aggregate_id: str,
        events: List[DomainEvent],
        expected_version: Optional[int] = None
    ) -> List[int]:
        """Append events to aggregate stream."""
        async with self._lock:
            # Get current events for aggregate
            aggregate_events = self._events[aggregate_id]
            current_version = len(aggregate_events)
            
            # Check optimistic concurrency
            if expected_version is not None and current_version != expected_version:
                raise ConcurrencyError(
                    f"Expected version {expected_version}, but stream is at version {current_version}"
                )
            
            # Append events
            positions = []
            for i, event in enumerate(events, start=current_version + 1):
                event.version = i
                aggregate_events.append(event)
                self._global_events.append(event)
                positions.append(i)
                
                # Notify subscribers
                await self._notify_subscribers(event)
            
            return positions
    
    async def load(
        self,
        aggregate_id: str,
        from_version: int = 0,
        to_version: Optional[int] = None
    ) -> List[DomainEvent]:
        """Load events from aggregate stream."""
        async with self._lock:
            events = self._events.get(aggregate_id, [])
            
            # Filter by version
            filtered = [
                event for event in events
                if event.version > from_version and
                (to_version is None or event.version <= to_version)
            ]
            
            return filtered
    
    async def load_all(
        self,
        from_position: int = 0,
        limit: int = 1000
    ) -> List[DomainEvent]:
        """Load all events from store."""
        async with self._lock:
            return self._global_events[from_position:from_position + limit]
    
    async def subscribe(
        self,
        handler: Callable[[DomainEvent], Awaitable[None]],
        from_position: int = 0
    ) -> str:
        """Subscribe to all events."""
        async with self._lock:
            subscription_id = f"sub_{self._next_subscription_id}"
            self._next_subscription_id += 1
            
            self._subscriptions[subscription_id] = handler
            
            # Send historical events
            for event in self._global_events[from_position:]:
                try:
                    await handler(event)
                except Exception as e:
                    logger.error(f"Error in subscription handler: {e}")
            
            return subscription_id
    
    async def unsubscribe(self, subscription_id: str) -> bool:
        """Unsubscribe from events."""
        async with self._lock:
            if subscription_id in self._subscriptions:
                del self._subscriptions[subscription_id]
                return True
            return False
    
    async def _notify_subscribers(self, event: DomainEvent) -> None:
        """Notify all subscribers about new event."""
        tasks = []
        for handler in list(self._subscriptions.values()):
            try:
                task = asyncio.create_task(handler(event))
                tasks.append(task)
            except Exception as e:
                logger.error(f"Error creating subscription task: {e}")
        
        # Wait for all handlers to complete (with timeout)
        if tasks:
            try:
                await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=30)
            except asyncio.TimeoutError:
                logger.warning("Event notification timeout")


# ============ SNAPSHOT STORE ============

class SnapshotStore(ABC):
    """Abstract base class for snapshot stores."""
    
    @abstractmethod
    async def save(
        self,
        aggregate_id: str,
        aggregate_type: str,
        snapshot: Dict[str, Any],
        version: int
    ) -> None:
        """Save aggregate snapshot."""
        pass
    
    @abstractmethod
    async def load(
        self,
        aggregate_id: str,
        aggregate_type: str
    ) -> Optional[Dict[str, Any]]:
        """Load aggregate snapshot."""
        pass
    
    @abstractmethod
    async def delete(
        self,
        aggregate_id: str,
        aggregate_type: str
    ) -> bool:
        """Delete aggregate snapshot."""
        pass


class InMemorySnapshotStore(SnapshotStore):
    """In-memory implementation of snapshot store."""
    
    def __init__(self):
        self._snapshots: Dict[str, Dict[str, Any]] = {}
        self._lock = asyncio.Lock()
    
    async def save(
        self,
        aggregate_id: str,
        aggregate_type: str,
        snapshot: Dict[str, Any],
        version: int
    ) -> None:
        """Save aggregate snapshot."""
        async with self._lock:
            key = f"{aggregate_type}:{aggregate_id}"
            self._snapshots[key] = {
                'snapshot': snapshot,
                'version': version,
                'timestamp': datetime.utcnow().isoformat()
            }
    
    async def load(
        self,
        aggregate_id: str,
        aggregate_type: str
    ) -> Optional[Dict[str, Any]]:
        """Load aggregate snapshot."""
        async with self._lock:
            key = f"{aggregate_type}:{aggregate_id}"
            data = self._snapshots.get(key)
            if data:
                return {
                    'state': data['snapshot'],
                    'version': data['version'],
                    'timestamp': data['timestamp']
                }
            return None
    
    async def delete(
        self,
        aggregate_id: str,
        aggregate_type: str
    ) -> bool:
        """Delete aggregate snapshot."""
        async with self._lock:
            key = f"{aggregate_type}:{aggregate_id}"
            if key in self._snapshots:
                del self._snapshots[key]
                return True
            return False


# ============ AGGREGATE ROOT ============

class AggregateRoot:
    """Base class for aggregate roots."""
    
    def __init__(self, aggregate_id: str):
        self._id = aggregate_id
        self._version = 0
        self._changes: List[DomainEvent] = []
        self._initial_state = self._capture_state()
    
    @property
    def id(self) -> str:
        """Get aggregate ID."""
        return self._id
    
    @property
    def version(self) -> int:
        """Get aggregate version."""
        return self._version
    
    @property
    def original_version(self) -> int:
        """Get original version (before any uncommitted changes)."""
        return self._version - len(self._changes)
    
    @property
    def changes(self) -> List[DomainEvent]:
        """Get uncommitted changes."""
        return self._changes.copy()
    
    def _capture_state(self) -> Dict[str, Any]:
        """Capture current state for change detection."""
        return {}
    
    def _has_state_changed(self) -> bool:
        """Check if state has changed."""
        current_state = self._capture_state()
        return current_state != self._initial_state
    
    def apply(self, event: DomainEvent) -> None:
        """Apply domain event to aggregate."""
        # Apply event to state
        self._apply_event(event)
        
        # Increment version
        self._version += 1
        event.version = self._version
        
        # Record change
        self._changes.append(event)
        
        # Update initial state
        self._initial_state = self._capture_state()
    
    def _apply_event(self, event: DomainEvent) -> None:
        """Apply event to aggregate state."""
        handler_name = f"on_{event.__class__.__name__}"
        handler = getattr(self, handler_name, None)
        
        if handler:
            handler(event)
        else:
            logger.warning(f"No handler found for event {event.__class__.__name__}")
    
    def mark_changes_as_committed(self) -> None:
        """Clear uncommitted changes."""
        self._changes.clear()
    
    def load_from_history(self, events: List[DomainEvent]) -> None:
        """Load aggregate from event history."""
        for event in events:
            self._apply_event(event)
            self._version = event.version
        
        self._initial_state = self._capture_state()
    
    def create_snapshot(self) -> Dict[str, Any]:
        """Create snapshot of aggregate state."""
        return {
            'id': self._id,
            'version': self._version,
            'timestamp': datetime.utcnow().isoformat()
        }
    
    def restore_from_snapshot(self, snapshot: Dict[str, Any]) -> None:
        """Restore aggregate from snapshot."""
        self._version = snapshot.get('version', 0)


# ============ REPOSITORY ============

class Repository(Generic[AggregateT]):
    """Repository for aggregates with event sourcing."""
    
    def __init__(
        self,
        event_store: EventStore,
        snapshot_store: Optional[SnapshotStore] = None,
        snapshot_threshold: int = 50
    ):
        self.event_store = event_store
        self.snapshot_store = snapshot_store
        self.snapshot_threshold = snapshot_threshold
        self._cache: Dict[str, AggregateT] = {}
        self._cache_lock = asyncio.Lock()
    
    async def save(self, aggregate: AggregateT) -> None:
        """Save aggregate changes."""
        # Get uncommitted changes
        changes = aggregate.changes
        if not changes:
            return
        
        # Save events to event store
        await self.event_store.append(
            aggregate_id=aggregate.id,
            events=changes,
            expected_version=aggregate.original_version
        )
        
        # Save snapshot if threshold reached
        if (self.snapshot_store and 
            aggregate.version % self.snapshot_threshold == 0):
            snapshot = aggregate.create_snapshot()
            await self.snapshot_store.save(
                aggregate_id=aggregate.id,
                aggregate_type=aggregate.__class__.__name__,
                snapshot=snapshot,
                version=aggregate.version
            )
        
        # Clear changes
        aggregate.mark_changes_as_committed()
        
        # Update cache
        async with self._cache_lock:
            self._cache[aggregate.id] = aggregate
    
    async def get(self, aggregate_id: str) -> Optional[AggregateT]:
        """Get aggregate by ID."""
        # Check cache
        async with self._cache_lock:
            cached = self._cache.get(aggregate_id)
            if cached:
                return cached
        
        # Load from snapshot if available
        snapshot = None
        if self.snapshot_store:
            # This is a limitation - we need to know the aggregate type
            # In practice, you might store type info with the aggregate
            pass
        
        # Load events
        events = await self.event_store.load(aggregate_id)
        if not events:
            return None
        
        # Create aggregate
        aggregate = self._create_aggregate(aggregate_id)
        aggregate.load_from_history(events)
        
        # Cache result
        async with self._cache_lock:
            self._cache[aggregate_id] = aggregate
        
        return aggregate
    
    def _create_aggregate(self, aggregate_id: str) -> AggregateT:
        """Create aggregate instance. Override in subclass."""
        raise NotImplementedError("Subclasses must implement _create_aggregate")
    
    async def exists(self, aggregate_id: str) -> bool:
        """Check if aggregate exists."""
        events = await self.event_store.load(aggregate_id)
        return len(events) > 0
    
    def clear_cache(self) -> None:
        """Clear repository cache."""
        self._cache.clear()


# ============ COMMAND BUS ============

class CommandHandler(Protocol, Generic[CommandT]):
    """Protocol for command handlers."""
    
    async def handle(self, command: CommandT) -> Any:
        """Handle a command."""
        ...


class CommandBus:
    """Command bus for processing commands."""
    
    def __init__(self):
        self._handlers: Dict[str, CommandHandler] = {}
        self._middlewares: List[Callable] = []
        self._lock = asyncio.Lock()
    
    def register(self, command_type: str, handler: CommandHandler) -> None:
        """Register command handler."""
        self._handlers[command_type] = handler
    
    def register_handler(self, handler: CommandHandler, command_class: Type[BaseCommand]) -> None:
        """Register handler for specific command class."""
        self._handlers[command_class.__name__] = handler
    
    def add_middleware(self, middleware: Callable) -> None:
        """Add middleware to command processing pipeline."""
        self._middlewares.append(middleware)
    
    async def execute(self, command: BaseCommand) -> Any:
        """Execute command."""
        # Apply middlewares
        processed_command = command
        for middleware in self._middlewares:
            if asyncio.iscoroutinefunction(middleware):
                processed_command = await middleware(processed_command)
            else:
                processed_command = middleware(processed_command)
        
        # Get handler
        handler = self._handlers.get(command.__class__.__name__)
        if not handler:
            raise ValueError(f"No handler registered for command {command.__class__.__name__}")
        
        # Execute handler
        return await handler.handle(processed_command)


# ============ EVENT BUS ============

class EventHandler(Protocol):
    """Protocol for event handlers."""
    
    async def handle(self, event: DomainEvent) -> None:
        """Handle a domain event."""
        ...


class EventBus:
    """Event bus for publishing and subscribing to events."""
    
    def __init__(self):
        self._handlers: Dict[str, List[EventHandler]] = defaultdict(list)
        self._middlewares: List[Callable] = []
        self._lock = asyncio.Lock()
    
    def subscribe(self, event_type: str, handler: EventHandler) -> None:
        """Subscribe handler to event type."""
        self._handlers[event_type].append(handler)
    
    def unsubscribe(self, event_type: str, handler: EventHandler) -> None:
        """Unsubscribe handler from event type."""
        if event_type in self._handlers:
            self._handlers[event_type].remove(handler)
    
    def add_middleware(self, middleware: Callable) -> None:
        """Add middleware to event processing pipeline."""
        self._middlewares.append(middleware)
    
    async def publish(self, event: DomainEvent) -> None:
        """Publish event to all subscribers."""
        # Apply middlewares
        processed_event = event
        for middleware in self._middlewares:
            if asyncio.iscoroutinefunction(middleware):
                processed_event = await middleware(processed_event)
            else:
                processed_event = middleware(processed_event)
        
        # Get handlers for this event type
        event_type = event.__class__.__name__
        async with self._lock:
            handlers = self._handlers.get(event_type, [])
        
        # Publish to all handlers
        tasks = []
        for handler in handlers:
            try:
                task = asyncio.create_task(handler.handle(processed_event))
                tasks.append(task)
            except Exception as e:
                logger.error(f"Error creating event handler task: {e}")
        
        # Wait for all handlers to complete
        if tasks:
            try:
                await asyncio.gather(*tasks, return_exceptions=True)
            except Exception as e:
                logger.error(f"Error in event handlers: {e}")
    
    async def publish_all(self, events: List[DomainEvent]) -> None:
        """Publish multiple events."""
        for event in events:
            await self.publish(event)


# ============ QUERY BUS ============

class QueryHandler(Protocol, Generic[QueryT, ResultT]):
    """Protocol for query handlers."""
    
    async def handle(self, query: QueryT) -> ResultT:
        """Handle a query."""
        ...


class QueryBus:
    """Query bus for processing queries."""
    
    def __init__(self):
        self._handlers: Dict[str, QueryHandler] = {}
        self._middlewares: List[Callable] = []
        self._cache: Dict[str, Any] = {}
        self._cache_ttl: Dict[str, datetime] = {}
        self._lock = asyncio.Lock()
    
    def register(self, query_type: str, handler: QueryHandler) -> None:
        """Register query handler."""
        self._handlers[query_type] = handler
    
    def add_middleware(self, middleware: Callable) -> None:
        """Add middleware to query processing pipeline."""
        self._middlewares.append(middleware)
    
    async def execute(self, query: BaseQuery, cache_ttl: Optional[int] = None) -> Any:
        """Execute query."""
        # Check cache
        if cache_ttl:
            cache_key = self._create_cache_key(query)
            async with self._lock:
                if cache_key in self._cache:
                    if cache_key in self._cache_ttl:
                        if datetime.utcnow() < self._cache_ttl[cache_key]:
                            return self._cache[cache_key]
                    else:
                        return self._cache[cache_key]
        
        # Apply middlewares
        processed_query = query
        for middleware in self._middlewares:
            if asyncio.iscoroutinefunction(middleware):
                processed_query = await middleware(processed_query)
            else:
                processed_query = middleware(processed_query)
        
        # Get handler
        handler = self._handlers.get(query.__class__.__name__)
        if not handler:
            raise ValueError(f"No handler registered for query {query.__class__.__name__}")
        
        # Execute handler
        result = await handler.handle(processed_query)
        
        # Cache result
        if cache_ttl:
            cache_key = self._create_cache_key(query)
            async with self._lock:
                self._cache[cache_key] = result
                self._cache_ttl[cache_key] = datetime.utcnow() + timedelta(seconds=cache_ttl)
        
        return result
    
    def _create_cache_key(self, query: BaseQuery) -> str:
        """Create cache key for query."""
        query_dict = query.to_dict()
        query_str = json.dumps(query_dict, sort_keys=True, default=str)
        return hashlib.md5(query_str.encode()).hexdigest()
    
    def clear_cache(self) -> None:
        """Clear query cache."""
        self._cache.clear()
        self._cache_ttl.clear()


# ============ SAGA / PROCESS MANAGER ============

class SagaStatus(Enum):
    """Saga status."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    COMPENSATING = "compensating"
    COMPENSATED = "compensated"


class Saga:
    """Base class for sagas (process managers)."""
    
    def __init__(self, saga_id: str, correlation_id: str):
        self.saga_id = saga_id
        self.correlation_id = correlation_id
        self.status = SagaStatus.PENDING
        self.data: Dict[str, Any] = {}
        self.created_at = datetime.utcnow()
        self.updated_at = self.created_at
    
    async def start(self, initial_data: Dict[str, Any]) -> List[BaseCommand]:
        """Start the saga."""
        self.status = SagaStatus.RUNNING
        self.data.update(initial_data)
        self.updated_at = datetime.utcnow()
        return await self.on_start(initial_data)
    
    async def on_start(self, initial_data: Dict[str, Any]) -> List[BaseCommand]:
        """Handle saga start. Override in subclasses."""
        return []
    
    async def handle_event(self, event: DomainEvent) -> List[BaseCommand]:
        """Handle domain event."""
        self.updated_at = datetime.utcnow()
        
        handler_name = f"on_{event.__class__.__name__}"
        handler = getattr(self, handler_name, None)
        
        if handler:
            if asyncio.iscoroutinefunction(handler):
                return await handler(event)
            else:
                return handler(event)
        
        return []
    
    async def compensate(self) -> List[BaseCommand]:
        """Compensate for completed steps."""
        self.status = SagaStatus.COMPENSATING
        self.updated_at = datetime.utcnow()
        return await self.on_compensate()
    
    async def on_compensate(self) -> List[BaseCommand]:
        """Handle compensation. Override in subclasses."""
        return []
    
    def mark_completed(self) -> None:
        """Mark saga as completed."""
        self.status = SagaStatus.COMPLETED
        self.updated_at = datetime.utcnow()
    
    def mark_failed(self) -> None:
        """Mark saga as failed."""
        self.status = SagaStatus.FAILED
        self.updated_at = datetime.utcnow()


class SagaRepository:
    """Repository for managing sagas."""
    
    def __init__(self):
        self._sagas: Dict[str, Saga] = {}
        self._lock = asyncio.Lock()
    
    async def save(self, saga: Saga) -> None:
        """Save saga."""
        async with self._lock:
            self._sagas[saga.saga_id] = saga
    
    async def get(self, saga_id: str) -> Optional[Saga]:
        """Get saga by ID."""
        async with self._lock:
            return self._sagas.get(saga_id)
    
    async def get_by_correlation(self, correlation_id: str) -> List[Saga]:
        """Get sagas by correlation ID."""
        async with self._lock:
            return [
                saga for saga in self._sagas.values()
                if saga.correlation_id == correlation_id
            ]
    
    async def delete(self, saga_id: str) -> None:
        """Delete saga."""
        async with self._lock:
            if saga_id in self._sagas:
                del self._sagas[saga_id]


class SagaManager:
    """Manages saga lifecycle."""
    
    def __init__(self, saga_repository: SagaRepository, command_bus: CommandBus):
        self.saga_repository = saga_repository
        self.command_bus = command_bus
    
    async def start_saga(
        self,
        saga_class: Type[Saga],
        correlation_id: str,
        initial_data: Dict[str, Any]
    ) -> str:
        """Start a new saga."""
        saga_id = str(uuid.uuid4())
        saga = saga_class(saga_id, correlation_id)
        
        # Start the saga
        commands = await saga.start(initial_data)
        
        # Save saga
        await self.saga_repository.save(saga)
        
        # Execute commands
        for command in commands:
            await self.command_bus.execute(command)
        
        return saga_id
    
    async def handle_event(self, event: DomainEvent) -> None:
        """Handle event for relevant sagas."""
        # Find sagas by correlation ID
        sagas = await self.saga_repository.get_by_correlation(event.correlation_id)
        
        for saga in sagas:
            if saga.status not in [SagaStatus.COMPLETED, SagaStatus.FAILED, SagaStatus.COMPENSATED]:
                # Handle event
                commands = await saga.handle_event(event)
                
                # Update saga
                await self.saga_repository.save(saga)
                
                # Execute commands
                for command in commands:
                    await self.command_bus.execute(command)


# ============ PROJECTIONS ============

class Projection:
    """Base class for projections (read models)."""
    
    def __init__(self):
        self._state: Dict[str, Any] = {}
    
    async def handle_event(self, event: DomainEvent) -> None:
        """Handle domain event."""
        handler_name = f"on_{event.__class__.__name__}"
        handler = getattr(self, handler_name, None)
        
        if handler:
            if asyncio.iscoroutinefunction(handler):
                await handler(event)
            else:
                handler(event)
    
    def get_state(self) -> Dict[str, Any]:
        """Get current state."""
        return self._state.copy()
    
    def clear(self) -> None:
        """Clear projection state."""
        self._state.clear()


class ProjectionManager:
    """Manages projections."""
    
    def __init__(self, event_bus: EventBus):
        self.event_bus = event_bus
        self._projections: List[Projection] = []
    
    def register_projection(self, projection: Projection) -> None:
        """Register a projection."""
        self._projections.append(projection)
        
        # Create and register event handler
        handler = ProjectionEventHandler(projection)
        
        # Get event types that projection handles
        event_types = self._get_projection_event_types(projection)
        
        # Subscribe to all event types
        for event_type in event_types:
            self.event_bus.subscribe(event_type, handler)
    
    def _get_projection_event_types(self, projection: Projection) -> List[str]:
        """Get event types that projection handles."""
        event_types = []
        
        for attr_name in dir(projection):
            if attr_name.startswith('on_'):
                event_type = attr_name[3:]  # Remove 'on_' prefix
                event_types.append(event_type)
        
        return event_types
    
    async def rebuild(self, event_store: EventStore) -> None:
        """Rebuild all projections from event store."""
        # Clear all projections
        for projection in self._projections:
            projection.clear()
        
        # Load all events
        position = 0
        batch_size = 1000
        
        while True:
            events = await event_store.load_all(position, batch_size)
            if not events:
                break
            
            # Apply events to all projections
            for projection in self._projections:
                for event in events:
                    await projection.handle_event(event)
            
            position += len(events)
            
            if len(events) < batch_size:
                break


class ProjectionEventHandler:
    """Event handler wrapper for projections."""
    
    def __init__(self, projection: Projection):
        self.projection = projection
    
    async def handle(self, event: DomainEvent) -> None:
        """Handle domain event."""
        await self.projection.handle_event(event)


# ============ MIDDLEWARE ============

class Middleware:
    """Base class for middleware."""
    
    async def __call__(self, message: Message, next_fn: Callable) -> Any:
        """Process message."""
        return await next_fn(message)


class LoggingMiddleware(Middleware):
    """Middleware for logging messages."""
    
    async def __call__(self, message: Message, next_fn: Callable) -> Any:
        """Log message before and after processing."""
        logger.info(f"Processing {message.__class__.__name__}: {message.message_id}")
        
        start_time = time.time()
        try:
            result = await next_fn(message)
            duration = time.time() - start_time
            
            logger.info(f"Processed {message.__class__.__name__} in {duration:.3f}s")
            return result
        except Exception as e:
            logger.error(f"Error processing {message.__class__.__name__}: {e}")
            raise


class ValidationMiddleware(Middleware):
    """Middleware for validating messages."""
    
    async def __call__(self, message: Message, next_fn: Callable) -> Any:
        """Validate message before processing."""
        # Basic validation
        if not message.message_id:
            raise ValueError("Message ID is required")
        
        if not message.correlation_id:
            raise ValueError("Correlation ID is required")
        
        return await next_fn(message)


class RetryMiddleware(Middleware):
    """Middleware for retrying failed operations."""
    
    def __init__(self, max_retries: int = 3, delay: float = 1.0):
        self.max_retries = max_retries
        self.delay = delay
    
    async def __call__(self, message: Message, next_fn: Callable) -> Any:
        """Retry operation on failure."""
        last_error = None
        
        for attempt in range(self.max_retries + 1):
            try:
                return await next_fn(message)
            except Exception as e:
                last_error = e
                
                if attempt < self.max_retries:
                    logger.warning(f"Retry {attempt + 1}/{self.max_retries} for {message.__class__.__name__}")
                    await asyncio.sleep(self.delay * (attempt + 1))
        
        raise last_error


# ============ WORKFLOW ENGINE ============

class WorkflowStep:
    """Represents a step in a workflow."""
    
    def __init__(
        self,
        step_id: str,
        action: Callable,
        compensation: Optional[Callable] = None,
        timeout: Optional[float] = None
    ):
        self.step_id = step_id
        self.action = action
        self.compensation = compensation
        self.timeout = timeout


class Workflow:
    """Manages multi-step workflows."""
    
    def __init__(self, workflow_id: str):
        self.workflow_id = workflow_id
        self.steps: List[WorkflowStep] = []
        self.current_step = 0
        self.status = "pending"
        self.results: Dict[str, Any] = {}
    
    def add_step(self, step: WorkflowStep) -> None:
        """Add step to workflow."""
        self.steps.append(step)
    
    async def execute(self) -> Dict[str, Any]:
        """Execute workflow."""
        self.status = "running"
        
        for i, step in enumerate(self.steps):
            self.current_step = i
            
            try:
                # Execute step
                if asyncio.iscoroutinefunction(step.action):
                    result = await self._execute_with_timeout(step.action, step.timeout)
                else:
                    result = step.action()
                
                # Store result
                self.results[step.step_id] = result
                
            except Exception as e:
                # Compensation
                await self._compensate(i)
                self.status = "failed"
                raise e
        
        self.status = "completed"
        return self.results
    
    async def _execute_with_timeout(self, coro: Callable, timeout: Optional[float]) -> Any:
        """Execute coroutine with timeout."""
        if timeout:
            return await asyncio.wait_for(coro(), timeout=timeout)
        else:
            return await coro()
    
    async def _compensate(self, failed_step_index: int) -> None:
        """Compensate for completed steps."""
        for i in range(failed_step_index - 1, -1, -1):
            step = self.steps[i]
            if step.compensation:
                try:
                    if asyncio.iscoroutinefunction(step.compensation):
                        await step.compensation()
                    else:
                        step.compensation()
                except Exception as e:
                    logger.error(f"Compensation failed for step {step.step_id}: {e}")


# ============ EVENT SOURCED VIEWS ============

class MaterializedView:
    """Materialized view for read optimization."""
    
    def __init__(self, name: str):
        self.name = name
        self.data: Dict[str, Any] = {}
        self.version = 0
        self.last_updated = datetime.utcnow()
    
    def update(self, event: DomainEvent) -> None:
        """Update view with event."""
        handler_name = f"on_{event.__class__.__name__}"
        handler = getattr(self, handler_name, None)
        
        if handler:
            handler(event)
            self.version += 1
            self.last_updated = datetime.utcnow()
    
    def get(self, key: str) -> Any:
        """Get value by key."""
        return self.data.get(key)
    
    def set(self, key: str, value: Any) -> None:
        """Set value by key."""
        self.data[key] = value


class ViewRepository:
    """Repository for materialized views."""
    
    def __init__(self):
        self._views: Dict[str, MaterializedView] = {}
        self._lock = asyncio.Lock()
    
    async def register(self, view: MaterializedView) -> None:
        """Register view."""
        async with self._lock:
            self._views[view.name] = view
    
    async def update(self, event: DomainEvent) -> None:
        """Update all views with event."""
        async with self._lock:
            for view in self._views.values():
                view.update(event)
    
    async def get_view(self, name: str) -> Optional[MaterializedView]:
        """Get view by name."""
        async with self._lock:
            return self._views.get(name)
    
    async def rebuild_all(self, event_store: EventStore) -> None:
        """Rebuild all views from event store."""
        async with self._lock:
            # Clear all views
            for view in self._views.values():
                view.data.clear()
                view.version = 0
            
            # Load all events
            position = 0
            batch_size = 1000
            
            while True:
                events = await event_store.load_all(position, batch_size)
                if not events:
                    break
                
                # Apply events to all views
                for event in events:
                    for view in self._views.values():
                        view.update(event)
                
                position += len(events)
                
                if len(events) < batch_size:
                    break


# ============ EXAMPLE DOMAIN ============

# Events
@register_event
@dataclass
class OrderCreatedEvent(DomainEvent):
    """Event raised when an order is created."""
    customer_id: str = ""
    total_amount: Decimal = Decimal("0")
    items: List[Dict[str, Any]] = field(default_factory=list)

@register_event
@dataclass
class OrderItemAddedEvent(DomainEvent):
    """Event raised when an item is added to an order."""
    item_id: str = ""
    product_id: str = ""
    quantity: int = 0
    price: Decimal = Decimal("0")

@register_event
@dataclass
class OrderStatusChangedEvent(DomainEvent):
    """Event raised when order status changes."""
    old_status: str = ""
    new_status: str = ""

@register_event
@dataclass
class PaymentProcessedEvent(DomainEvent):
    """Event raised when payment is processed."""
    payment_id: str = ""
    amount: Decimal = Decimal("0")
    status: str = ""

@register_event
@dataclass
class InventoryReservedEvent(DomainEvent):
    """Event raised when inventory is reserved."""
    product_id: str = ""
    quantity: int = 0

@register_event
@dataclass
class InventoryReservationFailedEvent(DomainEvent):
    """Event raised when inventory reservation fails."""
    product_id: str = ""
    quantity: int = 0
    reason: str = ""


# Commands
@register_command
@dataclass
class CreateOrderCommand(BaseCommand):
    """Command to create a new order."""
    customer_id: str = ""
    items: List[Dict[str, Any]] = field(default_factory=list)

@register_command
@dataclass
class AddOrderItemCommand(BaseCommand):
    """Command to add item to order."""
    order_id: str = ""
    item: Dict[str, Any] = field(default_factory=dict)

@register_command
@dataclass
class ProcessPaymentCommand(BaseCommand):
    """Command to process payment."""
    order_id: str = ""
    payment_method: str = ""
    amount: Decimal = Decimal("0")

@register_command
@dataclass
class ReserveInventoryCommand(BaseCommand):
    """Command to reserve inventory."""
    order_id: str = ""
    product_id: str = ""
    quantity: int = 0


# Queries
@register_query
@dataclass
class GetOrderQuery(BaseQuery):
    """Query to get order details."""
    order_id: str = ""

@register_query
@dataclass
class GetCustomerOrdersQuery(BaseQuery):
    """Query to get customer orders."""
    customer_id: str = ""
    limit: int = 100
    offset: int = 0

@register_query
@dataclass
class GetOrderStatisticsQuery(BaseQuery):
    """Query to get order statistics."""
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None


# Aggregate
class OrderAggregate(AggregateRoot):
    """Order aggregate."""
    
    def __init__(self, order_id: str):
        super().__init__(order_id)
        self.customer_id = ""
        self.items: List[Dict[str, Any]] = []
        self.total_amount = Decimal("0")
        self.status = "draft"
        self.created_at: Optional[datetime] = None
        self.updated_at: Optional[datetime] = None
    
    def create(self, customer_id: str, items: List[Dict[str, Any]]) -> None:
        """Create order."""
        if self.status != "draft":
            raise ValueError("Order already created")
        
        total = sum(Decimal(str(item.get("price", 0))) * item.get("quantity", 0) for item in items)
        
        event = OrderCreatedEvent.create(
            aggregate_id=self.id,
            customer_id=customer_id,
            total_amount=total,
            items=items
        )
        self.apply(event)
    
    def add_item(self, item: Dict[str, Any]) -> None:
        """Add item to order."""
        if self.status not in ["draft", "created"]:
            raise ValueError(f"Cannot add items to order in status: {self.status}")
        
        event = OrderItemAddedEvent.create(
            aggregate_id=self.id,
            item_id=item.get("id", str(uuid.uuid4())),
            product_id=item.get("product_id", ""),
            quantity=item.get("quantity", 0),
            price=Decimal(str(item.get("price", 0)))
        )
        self.apply(event)
    
    def change_status(self, new_status: str) -> None:
        """Change order status."""
        if self.status == new_status:
            return
        
        event = OrderStatusChangedEvent.create(
            aggregate_id=self.id,
            old_status=self.status,
            new_status=new_status
        )
        self.apply(event)
    
    def process_payment(self, payment_id: str, amount: Decimal, status: str) -> None:
        """Process payment."""
        event = PaymentProcessedEvent.create(
            aggregate_id=self.id,
            payment_id=payment_id,
            amount=amount,
            status=status
        )
        self.apply(event)
    
    def reserve_inventory(self, product_id: str, quantity: int) -> None:
        """Reserve inventory."""
        event = InventoryReservedEvent.create(
            aggregate_id=self.id,
            product_id=product_id,
            quantity=quantity
        )
        self.apply(event)
    
    def fail_inventory_reservation(self, product_id: str, quantity: int, reason: str) -> None:
        """Record failed inventory reservation."""
        event = InventoryReservationFailedEvent.create(
            aggregate_id=self.id,
            product_id=product_id,
            quantity=quantity,
            reason=reason
        )
        self.apply(event)
    
    # Event handlers
    def on_OrderCreatedEvent(self, event: OrderCreatedEvent) -> None:
        """Handle OrderCreatedEvent."""
        self.customer_id = event.customer_id
        self.items = event.items
        self.total_amount = event.total_amount
        self.status = "created"
        self.created_at = event.timestamp
        self.updated_at = event.timestamp
    
    def on_OrderItemAddedEvent(self, event: OrderItemAddedEvent) -> None:
        """Handle OrderItemAddedEvent."""
        self.items.append({
            "id": event.item_id,
            "product_id": event.product_id,
            "quantity": event.quantity,
            "price": event.price
        })
        self.total_amount += event.price * event.quantity
        self.updated_at = event.timestamp
    
    def on_OrderStatusChangedEvent(self, event: OrderStatusChangedEvent) -> None:
        """Handle OrderStatusChangedEvent."""
        self.status = event.new_status
        self.updated_at = event.timestamp
    
    def on_PaymentProcessedEvent(self, event: PaymentProcessedEvent) -> None:
        """Handle PaymentProcessedEvent."""
        # Could track payments in a list
        self.updated_at = event.timestamp
    
    def _capture_state(self) -> Dict[str, Any]:
        """Capture current state."""
        return {
            "customer_id": self.customer_id,
            "total_amount": str(self.total_amount),
            "status": self.status,
            "items_count": len(self.items)
        }
    
    def create_snapshot(self) -> Dict[str, Any]:
        """Create snapshot."""
        snapshot = super().create_snapshot()
        snapshot.update({
            "customer_id": self.customer_id,
            "items": self.items,
            "total_amount": str(self.total_amount),
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None
        })
        return snapshot


# Command Handlers
class OrderCommandHandler:
    """Handler for order commands."""
    
    def __init__(self, repository: Repository[OrderAggregate], event_bus: EventBus):
        self.repository = repository
        self.event_bus = event_bus
    
    async def handle(self, command: BaseCommand) -> List[DomainEvent]:
        """Handle command."""
        if isinstance(command, CreateOrderCommand):
            return await self._handle_create_order(command)
        elif isinstance(command, AddOrderItemCommand):
            return await self._handle_add_order_item(command)
        else:
            raise ValueError(f"Unsupported command: {command.__class__.__name__}")
    
    async def _handle_create_order(self, command: CreateOrderCommand) -> List[DomainEvent]:
        """Handle CreateOrderCommand."""
        order_id = str(uuid.uuid4())
        
        # Create aggregate
        order = OrderAggregate(order_id)
        order.create(command.customer_id, command.items)
        
        # Save aggregate
        await self.repository.save(order)
        
        # Publish events
        events = order.changes
        await self.event_bus.publish_all(events)
        
        return events
    
    async def _handle_add_order_item(self, command: AddOrderItemCommand) -> List[DomainEvent]:
        """Handle AddOrderItemCommand."""
        # Load aggregate
        order = await self.repository.get(command.order_id)
        if not order:
            raise ValueError(f"Order not found: {command.order_id}")
        
        # Add item
        order.add_item(command.item)
        
        # Save aggregate
        await self.repository.save(order)
        
        # Publish events
        events = order.changes
        await self.event_bus.publish_all(events)
        
        return events


# Repository for OrderAggregate
class OrderRepository(Repository[OrderAggregate]):
    """Repository for OrderAggregate."""
    
    def _create_aggregate(self, aggregate_id: str) -> OrderAggregate:
        """Create OrderAggregate instance."""
        return OrderAggregate(aggregate_id)


# Saga Example
class OrderProcessingSaga(Saga):
    """Saga for processing orders."""
    
    async def on_start(self, initial_data: Dict[str, Any]) -> List[BaseCommand]:
        """Start saga."""
        order_id = initial_data["order_id"]
        items = initial_data.get("items", [])
        
        # Reserve inventory for all items
        commands = []
        for item in items:
            commands.append(
                ReserveInventoryCommand(
                    order_id=order_id,
                    product_id=item.get("product_id", ""),
                    quantity=item.get("quantity", 0)
                )
            )
        
        return commands
    
    async def on_InventoryReservedEvent(self, event: InventoryReservedEvent) -> List[BaseCommand]:
        """Handle inventory reservation."""
        # Check if all items reserved
        # For simplicity, process payment after first reservation
        return [
            ProcessPaymentCommand(
                order_id=event.aggregate_id,
                payment_method="credit_card",
                amount=Decimal("100.00")  # Simplified
            )
        ]
    
    async def on_InventoryReservationFailedEvent(self, event: InventoryReservationFailedEvent) -> List[BaseCommand]:
        """Handle inventory reservation failure."""
        # Mark saga as failed
        self.mark_failed()
        return []
    
    async def on_PaymentProcessedEvent(self, event: PaymentProcessedEvent) -> List[BaseCommand]:
        """Handle payment processed."""
        if event.status == "completed":
            self.mark_completed()
        else:
            self.mark_failed()
        
        return []


# Projection Example
class OrderSummaryProjection(Projection):
    """Projection for order summaries."""
    
    def __init__(self):
        super().__init__()
        self._state = {
            "orders": {},
            "customer_orders": defaultdict(list),
            "status_counts": defaultdict(int),
            "daily_totals": defaultdict(Decimal)
        }
    
    async def on_OrderCreatedEvent(self, event: OrderCreatedEvent) -> None:
        """Handle OrderCreatedEvent."""
        order_id = event.aggregate_id
        
        # Store order
        self._state["orders"][order_id] = {
            "order_id": order_id,
            "customer_id": event.customer_id,
            "total_amount": str(event.total_amount),
            "status": "created",
            "created_at": event.timestamp.isoformat(),
            "items": event.items
        }
        
        # Update customer orders
        customer_id = event.customer_id
        self._state["customer_orders"][customer_id].append(order_id)
        
        # Update status counts
        self._state["status_counts"]["created"] += 1
        
        # Update daily totals
        date_str = event.timestamp.date().isoformat()
        self._state["daily_totals"][date_str] += event.total_amount
    
    async def on_OrderStatusChangedEvent(self, event: OrderStatusChangedEvent) -> None:
        """Handle OrderStatusChangedEvent."""
        order_id = event.aggregate_id
        
        if order_id in self._state["orders"]:
            old_status = event.old_status
            new_status = event.new_status
            
            # Update order status
            self._state["orders"][order_id]["status"] = new_status
            
            # Update status counts
            if old_status in self._state["status_counts"]:
                self._state["status_counts"][old_status] = max(0, self._state["status_counts"][old_status] - 1)
            self._state["status_counts"][new_status] += 1
    
    def get_order(self, order_id: str) -> Optional[Dict[str, Any]]:
        """Get order by ID."""
        return self._state["orders"].get(order_id)
    
    def get_customer_orders(self, customer_id: str) -> List[Dict[str, Any]]:
        """Get orders for customer."""
        order_ids = self._state["customer_orders"].get(customer_id, [])
        return [self._state["orders"][oid] for oid in order_ids if oid in self._state["orders"]]
    
    def get_status_summary(self) -> Dict[str, int]:
        """Get order counts by status."""
        return dict(self._state["status_counts"])


# Query Handlers
class OrderQueryHandler:
    """Handler for order queries."""
    
    def __init__(self, projection: OrderSummaryProjection):
        self.projection = projection
    
    async def handle(self, query: BaseQuery) -> Any:
        """Handle query."""
        if isinstance(query, GetOrderQuery):
            return self.projection.get_order(query.order_id)
        elif isinstance(query, GetCustomerOrdersQuery):
            return self.projection.get_customer_orders(query.customer_id)
        elif isinstance(query, GetOrderStatisticsQuery):
            return self.projection.get_status_summary()
        else:
            raise ValueError(f"Unsupported query: {query.__class__.__name__}")


# Materialized View Example
class OrderView(MaterializedView):
    """Materialized view for orders."""
    
    def __init__(self):
        super().__init__("order_view")
    
    def on_OrderCreatedEvent(self, event: OrderCreatedEvent) -> None:
        """Handle OrderCreatedEvent."""
        order_id = event.aggregate_id
        self.data[order_id] = {
            "order_id": order_id,
            "customer_id": event.customer_id,
            "total_amount": str(event.total_amount),
            "status": "created",
            "created_at": event.timestamp.isoformat()
        }
    
    def on_OrderStatusChangedEvent(self, event: OrderStatusChangedEvent) -> None:
        """Handle OrderStatusChangedEvent."""
        order_id = event.aggregate_id
        if order_id in self.data:
            self.data[order_id]["status"] = event.new_status


# ============ APPLICATION SERVICE ============

class OrderService:
    """Application service for order operations."""
    
    def __init__(
        self,
        command_bus: CommandBus,
        query_bus: QueryBus,
        saga_manager: SagaManager,
        repository: Repository[OrderAggregate]
    ):
        self.command_bus = command_bus
        self.query_bus = query_bus
        self.saga_manager = saga_manager
        self.repository = repository
    
    async def create_order(
        self,
        customer_id: str,
        items: List[Dict[str, Any]]
    ) -> str:
        """Create a new order."""
        # Create command
        command = CreateOrderCommand(
            customer_id=customer_id,
            items=items
        )
        
        # Execute command
        events = await self.command_bus.execute(command)
        
        # Start saga
        if events:
            order_id = events[0].aggregate_id
            await self.saga_manager.start_saga(
                saga_class=OrderProcessingSaga,
                correlation_id=command.message_id,
                initial_data={
                    "order_id": order_id,
                    "items": items
                }
            )
            return order_id
        
        return None
    
    async def add_order_item(
        self,
        order_id: str,
        item: Dict[str, Any]
    ) -> None:
        """Add item to order."""
        command = AddOrderItemCommand(
            order_id=order_id,
            item=item
        )
        await self.command_bus.execute(command)
    
    async def get_order(self, order_id: str) -> Optional[Dict[str, Any]]:
        """Get order by ID."""
        query = GetOrderQuery(order_id=order_id)
        return await self.query_bus.execute(query, cache_ttl=60)
    
    async def get_customer_orders(
        self,
        customer_id: str,
        limit: int = 100,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        """Get orders for customer."""
        query = GetCustomerOrdersQuery(
            customer_id=customer_id,
            limit=limit,
            offset=offset
        )
        return await self.query_bus.execute(query, cache_ttl=30)


# ============ WORKFLOW EXAMPLE ============

def create_order_workflow() -> Workflow:
    """Create order processing workflow."""
    workflow = Workflow("order_processing")
    
    # Step 1: Validate order
    workflow.add_step(WorkflowStep(
        step_id="validate",
        action=lambda: print("Validating order..."),
        compensation=lambda: print("Rolling back validation...")
    ))
    
    # Step 2: Reserve inventory
    workflow.add_step(WorkflowStep(
        step_id="reserve_inventory",
        action=lambda: print("Reserving inventory..."),
        compensation=lambda: print("Releasing inventory...")
    ))
    
    # Step 3: Process payment
    workflow.add_step(WorkflowStep(
        step_id="process_payment",
        action=lambda: print("Processing payment..."),
        compensation=lambda: print("Refunding payment...")
    ))
    
    return workflow


# ============ EXAMPLE USAGE ============

async def main_example():
    """Example usage of the complete system."""
    print("=" * 60)
    print("COMPLETE EVENT SOURCING & CQRS SYSTEM")
    print("=" * 60)
    
    # Create components
    event_store = InMemoryEventStore()
    snapshot_store = InMemorySnapshotStore()
    
    # Create repositories
    order_repository = OrderRepository(event_store, snapshot_store)
    
    # Create buses
    command_bus = CommandBus()
    event_bus = EventBus()
    query_bus = QueryBus()
    
    # Add middleware
    command_bus.add_middleware(LoggingMiddleware())
    command_bus.add_middleware(ValidationMiddleware())
    command_bus.add_middleware(RetryMiddleware(max_retries=3))
    
    event_bus.add_middleware(LoggingMiddleware())
    
    query_bus.add_middleware(LoggingMiddleware())
    
    # Create command handler
    order_command_handler = OrderCommandHandler(order_repository, event_bus)
    command_bus.register_handler(order_command_handler, CreateOrderCommand)
    command_bus.register_handler(order_command_handler, AddOrderItemCommand)
    
    # Create projection
    order_projection = OrderSummaryProjection()
    projection_manager = ProjectionManager(event_bus)
    projection_manager.register_projection(order_projection)
    
    # Create query handler
    order_query_handler = OrderQueryHandler(order_projection)
    query_bus.register("GetOrderQuery", order_query_handler)
    query_bus.register("GetCustomerOrdersQuery", order_query_handler)
    query_bus.register("GetOrderStatisticsQuery", order_query_handler)
    
    # Create saga components
    saga_repository = SagaRepository()
    saga_manager = SagaManager(saga_repository, command_bus)
    
    # Subscribe saga manager to events
    class SagaEventHandler:
        def __init__(self, saga_manager: SagaManager):
            self.saga_manager = saga_manager
        
        async def handle(self, event: DomainEvent) -> None:
            await self.saga_manager.handle_event(event)
    
    event_bus.subscribe("InventoryReservedEvent", SagaEventHandler(saga_manager))
    event_bus.subscribe("InventoryReservationFailedEvent", SagaEventHandler(saga_manager))
    event_bus.subscribe("PaymentProcessedEvent", SagaEventHandler(saga_manager))
    
    # Create materialized view
    order_view = OrderView()
    view_repository = ViewRepository()
    await view_repository.register(order_view)
    
    # Subscribe view to events
    class ViewEventHandler:
        def __init__(self, view_repository: ViewRepository):
            self.view_repository = view_repository
        
        async def handle(self, event: DomainEvent) -> None:
            await self.view_repository.update(event)
    
    event_bus.subscribe("OrderCreatedEvent", ViewEventHandler(view_repository))
    event_bus.subscribe("OrderStatusChangedEvent", ViewEventHandler(view_repository))
    
    # Create application service
    order_service = OrderService(
        command_bus=command_bus,
        query_bus=query_bus,
        saga_manager=saga_manager,
        repository=order_repository
    )
    
    # Example 1: Create an order
    print("\n1. Creating an order...")
    items = [
        {"product_id": "P001", "name": "Laptop", "price": "999.99", "quantity": 1},
        {"product_id": "P002", "name": "Mouse", "price": "29.99", "quantity": 2}
    ]
    
    try:
        order_id = await order_service.create_order("CUST-001", items)
        print(f"   Order created with ID: {order_id}")
    except Exception as e:
        print(f"   Error creating order: {e}")
        order_id = None
    
    # Example 2: Query order
    print("\n2. Querying order...")
    if order_id:
        order = await order_service.get_order(order_id)
        if order:
            print(f"   Order found: {order['customer_id']}, Total: ${order['total_amount']}")
    
    # Example 3: Add item to order
    print("\n3. Adding item to order...")
    if order_id:
        new_item = {"product_id": "P003", "name": "Keyboard", "price": "79.99", "quantity": 1}
        try:
            await order_service.add_order_item(order_id, new_item)
            print("   Item added successfully")
        except Exception as e:
            print(f"   Error adding item: {e}")
    
    # Example 4: Query updated order
    print("\n4. Querying updated order...")
    if order_id:
        updated_order = await order_service.get_order(order_id)
        if updated_order:
            print(f"   Updated total: ${updated_order['total_amount']}")
    
    # Example 5: Get customer orders
    print("\n5. Getting customer orders...")
    try:
        customer_orders = await order_service.get_customer_orders("CUST-001")
        print(f"   Customer has {len(customer_orders)} orders")
    except Exception as e:
        print(f"   Error getting customer orders: {e}")
    
    # Example 6: Get order statistics
    print("\n6. Getting order statistics...")
    stats_query = GetOrderStatisticsQuery()
    try:
        stats = await query_bus.execute(stats_query)
        print(f"   Order statistics: {stats}")
    except Exception as e:
        print(f"   Error getting statistics: {e}")
    
    # Example 7: Simulate inventory events
    print("\n7. Simulating inventory events...")
    
    if order_id:
        # Simulate successful reservation
        inventory_event = InventoryReservedEvent(
            aggregate_id=order_id,
            product_id="P001",
            quantity=1
        )
        await event_bus.publish(inventory_event)
        print("   Inventory reservation event published")
        
        # Simulate payment event
        payment_event = PaymentProcessedEvent(
            aggregate_id=order_id,
            payment_id="PAY-001",
            amount=Decimal("1109.97"),
            status="completed"
        )
        await event_bus.publish(payment_event)
        print("   Payment processed event published")
    
    # Example 8: Check materialized view
    print("\n8. Checking materialized view...")
    view = await view_repository.get_view("order_view")
    if view:
        if order_id:
            order_data = view.get(order_id)
            if order_data:
                print(f"   Order in view: {order_data.get('status', 'unknown')}")
        print(f"   View has {len(view.data)} orders")
    
    # Example 9: Rebuild projections
    print("\n9. Rebuilding projections...")
    try:
        await projection_manager.rebuild(event_store)
        print("   Projections rebuilt successfully")
    except Exception as e:
        print(f"   Error rebuilding projections: {e}")
    
    # Example 10: Workflow example
    print("\n10. Running workflow...")
    workflow = create_order_workflow()
    try:
        result = await workflow.execute()
        print(f"   Workflow completed: {workflow.status}")
    except Exception as e:
        print(f"   Workflow failed: {e}")
    
    # Example 11: Event store queries
    print("\n11. Querying event store...")
    all_events = await event_store.load_all(limit=10)
    print(f"   First 10 events: {len(all_events)} events")
    for event in all_events:
        print(f"     - {event.__class__.__name__}: {event.aggregate_id}")
    
    # Example 12: Test caching
    print("\n12. Testing query caching...")
    
    if order_id:
        # First query (not cached)
        start = time.time()
        order1 = await order_service.get_order(order_id)
        time1 = time.time() - start
        
        # Second query (should be cached)
        start = time.time()
        order2 = await order_service.get_order(order_id)
        time2 = time.time() - start
        
        print(f"   First query: {time1:.4f}s")
        print(f"   Second query: {time2:.4f}s")
        if time2 > 0:
            print(f"   Cache speedup: {time1/time2:.1f}x")
        
        # Clear cache
        query_bus.clear_cache()
        print("   Cache cleared")
    
    # Example 13: Test concurrency
    print("\n13. Testing concurrency...")
    
    async def create_multiple_orders():
        """Create multiple orders concurrently."""
        tasks = []
        for i in range(3):  # Reduced for example
            task = asyncio.create_task(
                order_service.create_order(f"CUST-{i:03d}", [{"product_id": "P001", "price": "100", "quantity": 1}])
            )
            tasks.append(task)
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        return results
    
    try:
        orders = await create_multiple_orders()
        successful = [r for r in orders if r is not None and not isinstance(r, Exception)]
        print(f"   Created {len(successful)} orders concurrently")
    except Exception as e:
        print(f"   Error in concurrent order creation: {e}")
    
    # Example 14: Error handling
    print("\n14. Testing error handling...")
    
    try:
        # Try to get non-existent order
        await order_service.get_order("non-existent")
    except Exception as e:
        print(f"   Expected error: {type(e).__name__}")
    
    print("\n" + "=" * 60)
    print("EXAMPLE COMPLETE")
    print("=" * 60)


if __name__ == "__main__":
    # Run the example
    asyncio.run(main_example())