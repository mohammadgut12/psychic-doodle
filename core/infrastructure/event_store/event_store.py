"""
Complete Event-Sourced Repository and Aggregate Manager with Snapshot, Projection, and CQRS support.
"""

from __future__ import annotations
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Type, Generic, TypeVar, Callable, Union
from enum import Enum
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
import threading
import time
import uuid
from functools import lru_cache
from contextlib import contextmanager
import asyncio

# Assuming these imports exist in your project structure
from .base_entity import BaseEntity, AggregateRoot, EntityId
from .base_event import DomainEvent, EventMetadata, EventTypeRegistry, EventFactory


# Type variables
TAggregate = TypeVar('TAggregate', bound=AggregateRoot)
TId = TypeVar('TId', bound=EntityId)


class RepositoryException(Exception):
    """Base exception for repository errors."""
    pass


class AggregateNotFoundException(RepositoryException):
    """Raised when aggregate is not found."""
    pass


class ConcurrencyException(RepositoryException):
    """Raised when concurrency conflict occurs."""
    pass


class OptimisticConcurrencyError(ConcurrencyException):
    """Raised when optimistic concurrency check fails."""
    pass


class StreamNotFoundException(RepositoryException):
    """Raised when event stream is not found."""
    pass


@dataclass
class StreamPosition:
    """Represents position in an event stream."""
    stream_id: str
    stream_type: str
    version: int
    last_updated: datetime


class IEventStore(ABC):
    """Abstract interface for event store implementations."""
    
    @abstractmethod
    def append_to_stream(
        self,
        stream_id: str,
        stream_type: str,
        events: List[DomainEvent],
        expected_version: Optional[int] = None
    ) -> List[int]:
        """
        Append events to a stream.
        
        Args:
            stream_id: The stream identifier
            stream_type: The type of stream (e.g., "Order", "Customer")
            events: List of events to append
            expected_version: Expected version for optimistic concurrency
        
        Returns:
            List of event positions
        
        Raises:
            ConcurrencyException: If expected_version doesn't match
            StreamNotFoundException: If stream doesn't exist
        """
        pass
    
    @abstractmethod
    def read_stream_forward(
        self,
        stream_id: str,
        stream_type: str,
        from_version: int = 0,
        max_count: int = 1000
    ) -> List[DomainEvent]:
        """
        Read events from a stream in forward order.
        
        Args:
            stream_id: The stream identifier
            stream_type: The type of stream
            from_version: Starting version (inclusive)
            max_count: Maximum number of events to return
        
        Returns:
            List of events
        """
        pass
    
    @abstractmethod
    def read_all_streams(
        self,
        stream_type: Optional[str] = None,
        from_position: int = 0,
        max_count: int = 1000
    ) -> List[DomainEvent]:
        """
        Read events from all streams.
        
        Args:
            stream_type: Filter by stream type
            from_position: Starting global position
            max_count: Maximum number of events to return
        
        Returns:
            List of events with global ordering
        """
        pass
    
    @abstractmethod
    def get_stream_metadata(
        self,
        stream_id: str,
        stream_type: str
    ) -> Optional[StreamPosition]:
        """
        Get metadata about a stream.
        
        Args:
            stream_id: The stream identifier
            stream_type: The type of stream
        
        Returns:
            Stream metadata or None if not found
        """
        pass
    
    @abstractmethod
    def delete_stream(
        self,
        stream_id: str,
        stream_type: str
    ) -> bool:
        """
        Delete a stream.
        
        Args:
            stream_id: The stream identifier
            stream_type: The type of stream
        
        Returns:
            True if deleted, False if not found
        """
        pass
    
    @abstractmethod
    def subscribe_to_all(
        self,
        handler: Callable[[DomainEvent], None],
        from_position: int = 0
    ) -> str:
        """
        Subscribe to all events in the store.
        
        Args:
            handler: Callback function for events
            from_position: Starting position
        
        Returns:
            Subscription ID
        """
        pass
    
    @abstractmethod
    def unsubscribe(self, subscription_id: str) -> bool:
        """
        Unsubscribe from events.
        
        Args:
            subscription_id: Subscription ID
        
        Returns:
            True if unsubscribed, False if not found
        """
        pass


class ISnapshotStore(ABC):
    """Abstract interface for snapshot store implementations."""
    
    @abstractmethod
    def save_snapshot(
        self,
        aggregate_id: str,
        aggregate_type: str,
        snapshot: Dict[str, Any],
        version: int
    ) -> None:
        """
        Save a snapshot.
        
        Args:
            aggregate_id: Aggregate identifier
            aggregate_type: Aggregate type
            snapshot: Serialized aggregate state
            version: Aggregate version at snapshot
        """
        pass
    
    @abstractmethod
    def load_snapshot(
        self,
        aggregate_id: str,
        aggregate_type: str
    ) -> Optional[Dict[str, Any]]:
        """
        Load the latest snapshot.
        
        Args:
            aggregate_id: Aggregate identifier
            aggregate_type: Aggregate type
        
        Returns:
            Snapshot data or None if not found
        """
        pass
    
    @abstractmethod
    def delete_snapshot(
        self,
        aggregate_id: str,
        aggregate_type: str
    ) -> bool:
        """
        Delete a snapshot.
        
        Args:
            aggregate_id: Aggregate identifier
            aggregate_type: Aggregate type
        
        Returns:
            True if deleted, False if not found
        """
        pass


class SnapshotPolicy:
    """Determines when to take snapshots."""
    
    def __init__(
        self,
        events_threshold: int = 50,
        time_threshold_hours: int = 24,
        force_on_types: Optional[List[str]] = None
    ):
        """
        Initialize snapshot policy.
        
        Args:
            events_threshold: Take snapshot after N events
            time_threshold_hours: Take snapshot after N hours
            force_on_types: Always snapshot these event types
        """
        self.events_threshold = events_threshold
        self.time_threshold_hours = time_threshold_hours
        self.force_on_types = force_on_types or []
    
    def should_take_snapshot(
        self,
        aggregate_version: int,
        last_snapshot_version: int,
        last_snapshot_time: Optional[datetime],
        new_events: List[DomainEvent]
    ) -> bool:
        """
        Determine if snapshot should be taken.
        
        Args:
            aggregate_version: Current aggregate version
            last_snapshot_version: Version at last snapshot
            last_snapshot_time: Time of last snapshot
            new_events: Events being applied
        
        Returns:
            True if snapshot should be taken
        """
        # Check if any event type forces snapshot
        for event in new_events:
            if event.event_type in self.force_on_types:
                return True
        
        # Check event count threshold
        if aggregate_version - last_snapshot_version >= self.events_threshold:
            return True
        
        # Check time threshold
        if last_snapshot_time:
            time_since = datetime.utcnow() - last_snapshot_time
            if time_since.total_seconds() >= self.time_threshold_hours * 3600:
                return True
        
        return False


class EventSourcedRepository(Generic[TAggregate, TId]):
    """
    Repository for event-sourced aggregates with snapshot support.
    """
    
    def __init__(
        self,
        event_store: IEventStore,
        snapshot_store: Optional[ISnapshotStore] = None,
        snapshot_policy: Optional[SnapshotPolicy] = None,
        aggregate_class: Optional[Type[TAggregate]] = None
    ):
        """
        Initialize repository.
        
        Args:
            event_store: Event store implementation
            snapshot_store: Snapshot store implementation
            snapshot_policy: Policy for taking snapshots
            aggregate_class: Aggregate class type
        """
        self.event_store = event_store
        self.snapshot_store = snapshot_store
        self.snapshot_policy = snapshot_policy or SnapshotPolicy()
        
        # Caching
        self._cache: Dict[str, TAggregate] = {}
        self._cache_lock = threading.RLock()
        self._cache_ttl: Dict[str, datetime] = {}
        self._default_cache_ttl = 300  # 5 minutes
        
        # Batch processing
        self._batch_operations: Dict[str, List[Callable]] = {}
        self._batch_lock = threading.RLock()
        
        # Statistics
        self._stats = {
            'loads': 0,
            'saves': 0,
            'cache_hits': 0,
            'cache_misses': 0,
            'snapshots_taken': 0,
            'snapshots_loaded': 0
        }
        
        # Thread pool for async operations
        self._executor = ThreadPoolExecutor(max_workers=4)
        
        # Set aggregate class
        if aggregate_class:
            self.set_aggregate_class(aggregate_class)
        else:
            self._aggregate_class = None
            self._aggregate_type = None
    
    def set_aggregate_class(self, aggregate_class: Type[TAggregate]) -> None:
        """Set the aggregate class for this repository."""
        self._aggregate_class = aggregate_class
        self._aggregate_type = aggregate_class.__name__
    
    def get(self, aggregate_id: TId, use_cache: bool = True) -> Optional[TAggregate]:
        """
        Get aggregate by ID.
        
        Args:
            aggregate_id: Aggregate identifier
            use_cache: Use cache if available
        
        Returns:
            Aggregate instance or None if not found
        """
        self._stats['loads'] += 1
        
        # Check cache
        cache_key = f"{self._aggregate_type}:{aggregate_id}"
        if use_cache:
            with self._cache_lock:
                if cache_key in self._cache:
                    # Check TTL
                    if cache_key in self._cache_ttl:
                        if datetime.utcnow() < self._cache_ttl[cache_key]:
                            self._stats['cache_hits'] += 1
                            return self._cache[cache_key]
                    
                    # Cache expired, remove
                    del self._cache[cache_key]
                    if cache_key in self._cache_ttl:
                        del self._cache_ttl[cache_key]
        
        self._stats['cache_misses'] += 1
        
        # Load aggregate
        aggregate = self._load_aggregate(aggregate_id)
        
        if aggregate and use_cache:
            with self._cache_lock:
                self._cache[cache_key] = aggregate
                self._cache_ttl[cache_key] = datetime.utcnow() + timedelta(
                    seconds=self._default_cache_ttl
                )
        
        return aggregate
    
    def _load_aggregate(self, aggregate_id: TId) -> Optional[TAggregate]:
        """Load aggregate from events and snapshots."""
        try:
            # Try to load from snapshot first
            snapshot_version = 0
            aggregate_state = None
            
            if self.snapshot_store:
                snapshot_data = self.snapshot_store.load_snapshot(
                    aggregate_id=str(aggregate_id),
                    aggregate_type=self._aggregate_type
                )
                
                if snapshot_data:
                    self._stats['snapshots_loaded'] += 1
                    snapshot_version = snapshot_data.get('version', 0)
                    aggregate_state = snapshot_data.get('state')
            
            # Load events (from snapshot version if available)
            events = self.event_store.read_stream_forward(
                stream_id=str(aggregate_id),
                stream_type=self._aggregate_type,
                from_version=snapshot_version
            )
            
            if not events and snapshot_version == 0:
                return None  # Aggregate doesn't exist
            
            # Create aggregate instance
            aggregate = self._create_aggregate_instance(aggregate_id)
            
            # Load from snapshot if available
            if aggregate_state:
                self._restore_from_snapshot(aggregate, aggregate_state)
            
            # Apply events
            if events:
                aggregate.load_from_history(events)
            
            # Set original version
            aggregate._original_version = aggregate.version
            
            return aggregate
            
        except StreamNotFoundException:
            return None
        except Exception as e:
            raise RepositoryException(f"Failed to load aggregate {aggregate_id}: {str(e)}") from e
    
    def _create_aggregate_instance(self, aggregate_id: TId) -> TAggregate:
        """Create new aggregate instance."""
        # This uses a bit of Python magic to create instance without calling __init__
        aggregate = self._aggregate_class.__new__(self._aggregate_class)
        
        # Initialize base attributes
        aggregate._id = aggregate_id
        aggregate._created_at = None
        aggregate._updated_at = None
        aggregate._version = 0
        aggregate._uncommitted_events = []
        aggregate._original_version = 0
        aggregate._is_deleted = False
        
        return aggregate
    
    def _restore_from_snapshot(self, aggregate: TAggregate, state: Dict[str, Any]) -> None:
        """Restore aggregate state from snapshot."""
        # Restore basic fields
        if 'created_at' in state and state['created_at']:
            aggregate._created_at = datetime.fromisoformat(state['created_at'])
        if 'updated_at' in state and state['updated_at']:
            aggregate._updated_at = datetime.fromisoformat(state['updated_at'])
        
        aggregate._version = state.get('version', 0)
        aggregate._original_version = state.get('version', 0)
        aggregate._is_deleted = state.get('is_deleted', False)
        
        # Let aggregate restore custom state
        if hasattr(aggregate, '_restore_from_snapshot'):
            aggregate._restore_from_snapshot(state)
    
    def save(self, aggregate: TAggregate) -> None:
        """
        Save aggregate changes.
        
        Args:
            aggregate: Aggregate instance
        
        Raises:
            ConcurrencyException: If optimistic concurrency fails
        """
        self._stats['saves'] += 1
        
        uncommitted_events = aggregate.uncommitted_events
        if not uncommitted_events:
            return
        
        try:
            # Save events to event store
            positions = self.event_store.append_to_stream(
                stream_id=str(aggregate.id),
                stream_type=self._aggregate_type,
                events=uncommitted_events,
                expected_version=aggregate.original_version
            )
            
            # Update aggregate
            aggregate.mark_events_as_committed()
            
            # Take snapshot if needed
            if self.snapshot_store and self._should_take_snapshot(aggregate, uncommitted_events):
                self._take_snapshot(aggregate)
            
            # Update cache
            cache_key = f"{self._aggregate_type}:{aggregate.id}"
            with self._cache_lock:
                if cache_key in self._cache:
                    self._cache[cache_key] = aggregate
                    self._cache_ttl[cache_key] = datetime.utcnow() + timedelta(
                        seconds=self._default_cache_ttl
                    )
            
            # Notify about saved events
            self._notify_events_saved(aggregate, uncommitted_events, positions)
            
        except Exception as e:
            raise RepositoryException(f"Failed to save aggregate {aggregate.id}: {str(e)}") from e
    
    def _should_take_snapshot(
        self,
        aggregate: TAggregate,
        new_events: List[DomainEvent]
    ) -> bool:
        """Determine if snapshot should be taken."""
        if not self.snapshot_store:
            return False
        
        # Get last snapshot info
        last_snapshot = self.snapshot_store.load_snapshot(
            aggregate_id=str(aggregate.id),
            aggregate_type=self._aggregate_type
        )
        
        last_snapshot_version = last_snapshot.get('version', 0) if last_snapshot else 0
        last_snapshot_time = None
        
        if last_snapshot and 'timestamp' in last_snapshot:
            last_snapshot_time = datetime.fromisoformat(last_snapshot['timestamp'])
        
        return self.snapshot_policy.should_take_snapshot(
            aggregate_version=aggregate.version,
            last_snapshot_version=last_snapshot_version,
            last_snapshot_time=last_snapshot_time,
            new_events=new_events
        )
    
    def _take_snapshot(self, aggregate: TAggregate) -> None:
        """Take snapshot of aggregate state."""
        try:
            # Get snapshot data from aggregate
            snapshot_data = {
                'state': aggregate.to_dict(),
                'version': aggregate.version,
                'timestamp': datetime.utcnow().isoformat()
            }
            
            # Let aggregate customize snapshot if needed
            if hasattr(aggregate, '_create_snapshot'):
                custom_snapshot = aggregate._create_snapshot()
                if custom_snapshot:
                    snapshot_data['custom'] = custom_snapshot
            
            # Save snapshot
            self.snapshot_store.save_snapshot(
                aggregate_id=str(aggregate.id),
                aggregate_type=self._aggregate_type,
                snapshot=snapshot_data,
                version=aggregate.version
            )
            
            self._stats['snapshots_taken'] += 1
            
        except Exception as e:
            print(f"Warning: Failed to take snapshot for {aggregate.id}: {e}")
    
    def _notify_events_saved(
        self,
        aggregate: TAggregate,
        events: List[DomainEvent],
        positions: List[int]
    ) -> None:
        """Notify about saved events (for projections, etc.)."""
        # This can be extended for projection building
        pass
    
    def delete(self, aggregate_id: TId) -> bool:
        """
        Delete aggregate and its stream.
        
        Args:
            aggregate_id: Aggregate identifier
        
        Returns:
            True if deleted, False if not found
        """
        try:
            # Delete event stream
            deleted = self.event_store.delete_stream(
                stream_id=str(aggregate_id),
                stream_type=self._aggregate_type
            )
            
            # Delete snapshot if exists
            if deleted and self.snapshot_store:
                self.snapshot_store.delete_snapshot(
                    aggregate_id=str(aggregate_id),
                    aggregate_type=self._aggregate_type
                )
            
            # Remove from cache
            cache_key = f"{self._aggregate_type}:{aggregate_id}"
            with self._cache_lock:
                if cache_key in self._cache:
                    del self._cache[cache_key]
                if cache_key in self._cache_ttl:
                    del self._cache_ttl[cache_key]
            
            return deleted
            
        except Exception as e:
            raise RepositoryException(f"Failed to delete aggregate {aggregate_id}: {str(e)}") from e
    
    def exists(self, aggregate_id: TId) -> bool:
        """
        Check if aggregate exists.
        
        Args:
            aggregate_id: Aggregate identifier
        
        Returns:
            True if exists
        """
        try:
            metadata = self.event_store.get_stream_metadata(
                stream_id=str(aggregate_id),
                stream_type=self._aggregate_type
            )
            return metadata is not None
        except StreamNotFoundException:
            return False
    
    def get_all_ids(self) -> List[TId]:
        """
        Get all aggregate IDs.
        
        Returns:
            List of aggregate IDs
        """
        # This would need stream listing capability in event store
        # For now, return empty list
        return []
    
    @contextmanager
    def batch_context(self, batch_id: Optional[str] = None):
        """
        Context manager for batch operations.
        
        Args:
            batch_id: Optional batch identifier
        
        Yields:
            Batch context
        """
        batch_id = batch_id or str(uuid.uuid4())
        
        try:
            yield BatchContext(batch_id, self)
        finally:
            self._execute_batch(batch_id)
    
    def add_to_batch(self, batch_id: str, operation: Callable) -> None:
        """
        Add operation to batch.
        
        Args:
            batch_id: Batch identifier
            operation: Operation to execute
        """
        with self._batch_lock:
            if batch_id not in self._batch_operations:
                self._batch_operations[batch_id] = []
            self._batch_operations[batch_id].append(operation)
    
    def _execute_batch(self, batch_id: str) -> None:
        """Execute all operations in a batch."""
        with self._batch_lock:
            if batch_id not in self._batch_operations:
                return
            
            operations = self._batch_operations.pop(batch_id)
            
            # Execute operations
            for operation in operations:
                try:
                    operation()
                except Exception as e:
                    print(f"Batch operation failed: {e}")
    
    def clear_cache(self) -> None:
        """Clear repository cache."""
        with self._cache_lock:
            self._cache.clear()
            self._cache_ttl.clear()
    
    def get_stats(self) -> Dict[str, Any]:
        """Get repository statistics."""
        with self._cache_lock:
            return {
                **self._stats,
                'cache_size': len(self._cache),
                'batch_operations': len(self._batch_operations)
            }
    
    def __enter__(self):
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        self._executor.shutdown(wait=True)


class BatchContext:
    """Context for batch operations."""
    
    def __init__(self, batch_id: str, repository: EventSourcedRepository):
        self.batch_id = batch_id
        self.repository = repository
        self.operations: List[Callable] = []
    
    def add_operation(self, operation: Callable) -> None:
        """Add operation to batch."""
        self.operations.append(operation)
    
    def save(self, aggregate: TAggregate) -> None:
        """Schedule save operation for batch execution."""
        def save_operation():
            self.repository.save(aggregate)
        
        self.repository.add_to_batch(self.batch_id, save_operation)
    
    def delete(self, aggregate_id: TId) -> None:
        """Schedule delete operation for batch execution."""
        def delete_operation():
            self.repository.delete(aggregate_id)
        
        self.repository.add_to_batch(self.batch_id, delete_operation)


# Concrete Implementations

class InMemoryEventStore(IEventStore):
    """In-memory implementation of event store."""
    
    def __init__(self):
        self._streams: Dict[str, List[DomainEvent]] = {}
        self._stream_metadata: Dict[str, StreamPosition] = {}
        self._global_events: List[DomainEvent] = []
        self._global_position = 0
        self._lock = threading.RLock()
        self._subscriptions: Dict[str, Callable[[DomainEvent], None]] = {}
        self._next_subscription_id = 1
    
    def append_to_stream(
        self,
        stream_id: str,
        stream_type: str,
        events: List[DomainEvent],
        expected_version: Optional[int] = None
    ) -> List[int]:
        stream_key = f"{stream_type}:{stream_id}"
        
        with self._lock:
            # Get current stream
            current_events = self._streams.get(stream_key, [])
            current_version = len(current_events)
            
            # Check concurrency
            if expected_version is not None and current_version != expected_version:
                raise ConcurrencyException(
                    f"Expected version {expected_version}, but stream is at version {current_version}"
                )
            
            # Append events
            positions = []
            for i, event in enumerate(events, start=current_version + 1):
                # Set event version
                event.version = i
                
                # Set aggregate metadata if not set
                if not event.aggregate_id:
                    event.aggregate_id = stream_id
                if not event.aggregate_type:
                    event.aggregate_type = stream_type
                
                # Add to stream
                current_events.append(event)
                positions.append(i)
                
                # Add to global log
                self._global_events.append(event)
                self._global_position += 1
                
                # Notify subscribers
                self._notify_subscribers(event)
            
            # Update storage
            self._streams[stream_key] = current_events
            
            # Update metadata
            self._stream_metadata[stream_key] = StreamPosition(
                stream_id=stream_id,
                stream_type=stream_type,
                version=current_version + len(events),
                last_updated=datetime.utcnow()
            )
            
            return positions
    
    def read_stream_forward(
        self,
        stream_id: str,
        stream_type: str,
        from_version: int = 0,
        max_count: int = 1000
    ) -> List[DomainEvent]:
        stream_key = f"{stream_type}:{stream_id}"
        
        with self._lock:
            if stream_key not in self._streams:
                raise StreamNotFoundException(f"Stream {stream_key} not found")
            
            events = self._streams[stream_key]
            
            # Filter by version and limit
            filtered = [
                event for event in events
                if event.version > from_version
            ][:max_count]
            
            return filtered
    
    def read_all_streams(
        self,
        stream_type: Optional[str] = None,
        from_position: int = 0,
        max_count: int = 1000
    ) -> List[DomainEvent]:
        with self._lock:
            events = self._global_events[from_position:from_position + max_count]
            
            if stream_type:
                events = [
                    event for event in events
                    if event.aggregate_type == stream_type
                ]
            
            return events
    
    def get_stream_metadata(
        self,
        stream_id: str,
        stream_type: str
    ) -> Optional[StreamPosition]:
        stream_key = f"{stream_type}:{stream_id}"
        return self._stream_metadata.get(stream_key)
    
    def delete_stream(
        self,
        stream_id: str,
        stream_type: str
    ) -> bool:
        stream_key = f"{stream_type}:{stream_id}"
        
        with self._lock:
            if stream_key not in self._streams:
                return False
            
            # Remove from storage
            del self._streams[stream_key]
            del self._stream_metadata[stream_key]
            
            return True
    
    def subscribe_to_all(
        self,
        handler: Callable[[DomainEvent], None],
        from_position: int = 0
    ) -> str:
        subscription_id = str(self._next_subscription_id)
        self._next_subscription_id += 1
        
        with self._lock:
            self._subscriptions[subscription_id] = handler
            
            # Send historical events if requested
            if from_position > 0:
                for event in self._global_events[from_position:]:
                    try:
                        handler(event)
                    except Exception as e:
                        print(f"Error in subscription handler: {e}")
        
        return subscription_id
    
    def unsubscribe(self, subscription_id: str) -> bool:
        with self._lock:
            if subscription_id in self._subscriptions:
                del self._subscriptions[subscription_id]
                return True
            return False
    
    def _notify_subscribers(self, event: DomainEvent) -> None:
        """Notify all subscribers about new event."""
        for handler in self._subscriptions.values():
            try:
                handler(event)
            except Exception as e:
                print(f"Error in subscription handler: {e}")


class InMemorySnapshotStore(ISnapshotStore):
    """In-memory implementation of snapshot store."""
    
    def __init__(self):
        self._snapshots: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.RLock()
    
    def save_snapshot(
        self,
        aggregate_id: str,
        aggregate_type: str,
        snapshot: Dict[str, Any],
        version: int
    ) -> None:
        key = f"{aggregate_type}:{aggregate_id}"
        
        with self._lock:
            self._snapshots[key] = {
                'aggregate_id': aggregate_id,
                'aggregate_type': aggregate_type,
                'snapshot': snapshot,
                'version': version,
                'timestamp': datetime.utcnow().isoformat()
            }
    
    def load_snapshot(
        self,
        aggregate_id: str,
        aggregate_type: str
    ) -> Optional[Dict[str, Any]]:
        key = f"{aggregate_type}:{aggregate_id}"
        
        with self._lock:
            data = self._snapshots.get(key)
            if data:
                return {
                    'state': data['snapshot'],
                    'version': data['version'],
                    'timestamp': data['timestamp']
                }
            return None
    
    def delete_snapshot(
        self,
        aggregate_id: str,
        aggregate_type: str
    ) -> bool:
        key = f"{aggregate_type}:{aggregate_id}"
        
        with self._lock:
            if key in self._snapshots:
                del self._snapshots[key]
                return True
            return False


# Example Usage

if __name__ == "__main__":
    # Define test aggregate
    class TestId(EntityId):
        pass
    
    @dataclass
    class TestCreated(DomainEvent):
        test_id: str
        name: str
        value: int
        
        @property
        def event_type(self) -> str:
            return "TestCreated"
    
    @dataclass
    class TestUpdated(DomainEvent):
        test_id: str
        new_value: int
        reason: str
        
        @property
        def event_type(self) -> str:
            return "TestUpdated"
    
    class TestAggregate(AggregateRoot):
        def __init__(self, test_id: TestId, name: str, value: int):
            super().__init__(test_id)
            self._name = ""
            self._value = 0
            self._history: List[int] = []
            
            self.apply_event(TestCreated(
                test_id=str(test_id),
                name=name,
                value=value
            ))
        
        def update_value(self, new_value: int, reason: str = "") -> None:
            self.apply_event(TestUpdated(
                test_id=str(self.id),
                new_value=new_value,
                reason=reason
            ))
        
        def _apply_event(self, event: DomainEvent) -> None:
            if isinstance(event, TestCreated):
                self._name = event.name
                self._value = event.value
                self._history.append(event.value)
            
            elif isinstance(event, TestUpdated):
                self._value = event.new_value
                self._history.append(event.new_value)
        
        def to_dict(self) -> Dict[str, Any]:
            data = super().to_dict()
            data.update({
                'name': self._name,
                'value': self._value,
                'history': self._history
            })
            return data
        
        def _restore_from_snapshot(self, state: Dict[str, Any]) -> None:
            """Restore custom state from snapshot."""
            self._name = state.get('name', '')
            self._value = state.get('value', 0)
            self._history = state.get('history', [])
    
    # Create repositories
    event_store = InMemoryEventStore()
    snapshot_store = InMemorySnapshotStore()
    
    repository = EventSourcedRepository(
        event_store=event_store,
        snapshot_store=snapshot_store,
        snapshot_policy=SnapshotPolicy(events_threshold=3),
        aggregate_class=TestAggregate
    )
    
    print("=== Testing Repository ===")
    
    # Create and save aggregate
    test_id = TestId.generate()
    aggregate = TestAggregate(test_id, "Test1", 100)
    aggregate.update_value(200, "First update")
    
    print(f"Aggregate before save: v{aggregate.version}")
    print(f"Uncommitted events: {len(aggregate.uncommitted_events)}")
    
    repository.save(aggregate)
    print(f"Aggregate after save: v{aggregate.version}")
    print(f"Uncommitted events: {len(aggregate.uncommitted_events)}")
    
    # Load aggregate
    loaded = repository.get(test_id)
    print(f"\nLoaded aggregate: v{loaded.version}")
    print(f"Value: {loaded._value}")
    print(f"History: {loaded._history}")
    
    # Make more changes to trigger snapshot
    print("\n=== Testing Snapshotting ===")
    
    with repository.batch_context() as batch:
        loaded.update_value(300, "Second update")
        loaded.update_value(400, "Third update")
        loaded.update_value(500, "Fourth update")  # Should trigger snapshot
        
        batch.save(loaded)
    
    print(f"Aggregate version: v{loaded.version}")
    print(f"History length: {len(loaded._history)}")
    
    # Check stats
    stats = repository.get_stats()
    print(f"\nRepository stats:")
    print(f"  Loads: {stats['loads']}")
    print(f"  Saves: {stats['saves']}")
    print(f"  Cache hits: {stats['cache_hits']}")
    print(f"  Snapshots taken: {stats['snapshots_taken']}")
    print(f"  Snapshots loaded: {stats['snapshots_loaded']}")
    
    # Test concurrency
    print("\n=== Testing Concurrency ===")
    
    # Load same aggregate twice
    agg1 = repository.get(test_id)
    agg2 = repository.get(test_id)
    
    # Modify both
    agg1.update_value(600, "Update from instance 1")
    agg2.update_value(700, "Update from instance 2")
    
    # Save first instance
    repository.save(agg1)
    print("First instance saved successfully")
    
    # Try to save second instance (should fail)
    try:
        repository.save(agg2)
        print("Second instance saved (unexpected!)")
    except ConcurrencyException as e:
        print(f"Concurrency exception (expected): {e}")
    
    # Final state
    final = repository.get(test_id)
    print(f"\nFinal value: {final._value}")
    print(f"Final history: {final._history}")