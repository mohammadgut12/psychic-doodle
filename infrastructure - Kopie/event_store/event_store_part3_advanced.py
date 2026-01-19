"""
Event Store System - Part 3: Advanced Features & Final Improvements
Complete Production-Ready Implementation
"""

from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Any, Optional, Type, Tuple, AsyncIterator, Callable, Awaitable
import json
import asyncio
import uuid
import logging
import pickle
import hashlib
from collections import defaultdict
from decimal import Decimal
from enum import Enum
import time

logger = logging.getLogger(__name__)

# ============================================================================
# Improved Event Registry with Module Path Resolution
# ============================================================================

class EventRegistry:
    """Centralized event registry with module path resolution."""
    
    _registry: Dict[str, Type[DomainEvent]] = {}
    _modules_registered: bool = False
    
    @classmethod
    def register(cls, event_class: Type[DomainEvent]) -> Type[DomainEvent]:
        """Register an event class."""
        cls._registry[event_class.__name__] = event_class
        logger.debug(f"Registered event: {event_class.__name__}")
        return event_class
    
    @classmethod
    def get(cls, event_name: str) -> Optional[Type[DomainEvent]]:
        """Get event class by name."""
        return cls._registry.get(event_name)
    
    @classmethod
    def register_module(cls, module_name: str):
        """Dynamically register all events from a module."""
        try:
            import importlib
            module = importlib.import_module(module_name)
            
            # Find all DomainEvent subclasses in module
            for attr_name in dir(module):
                attr = getattr(module, attr_name)
                if (isinstance(attr, type) and 
                    issubclass(attr, DomainEvent) and 
                    attr != DomainEvent):
                    cls.register(attr)
            
            logger.info(f"Registered events from module: {module_name}")
            
        except ImportError as e:
            logger.warning(f"Could not import module {module_name}: {e}")
        except Exception as e:
            logger.error(f"Error registering module {module_name}: {e}")
    
    @classmethod
    def register_all_domain_events(cls):
        """Register events from standard domain modules."""
        modules_to_register = [
            "domain.events",
            "domain.order_events",
            "domain.user_events",
            "domain.payment_events"
        ]
        
        for module in modules_to_register:
            cls.register_module(module)
        
        cls._modules_registered = True
    
    @classmethod
    def get_all_registered(cls) -> Dict[str, Type[DomainEvent]]:
        """Get all registered events."""
        if not cls._modules_registered:
            cls.register_all_domain_events()
        return cls._registry.copy()

# Decorator for easy event registration
def register_event(event_class: Type[DomainEvent]) -> Type[DomainEvent]:
    """Decorator to register event classes."""
    return EventRegistry.register(event_class)

# ============================================================================
# Enhanced Event with Better Registry Handling
# ============================================================================

@dataclass
class DomainEvent(ABC):
    """Enhanced DomainEvent with improved registry handling."""
    
    aggregate_id: str
    aggregate_type: str
    event_type: str
    data: Dict[str, Any]
    metadata: EventMetadata = field(default_factory=EventMetadata)
    version: int = 1
    
    @property
    def event_name(self) -> str:
        return self.__class__.__name__
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'aggregate_id': self.aggregate_id,
            'aggregate_type': self.aggregate_type,
            'event_type': self.event_type,
            'data': self.data,
            'metadata': self.metadata.to_dict(),
            'version': self.version,
            'event_name': self.event_name
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> DomainEvent:
        """Improved deserialization with better error handling."""
        try:
            event_type = data.get('event_name') or data.get('event_type')
            if not event_type:
                raise ValueError("Event type not specified")
            
            # Try to get from registry
            event_class = EventRegistry.get(event_type)
            
            if not event_class:
                # Try to load events from modules if not already done
                if not EventRegistry._modules_registered:
                    EventRegistry.register_all_domain_events()
                    event_class = EventRegistry.get(event_type)
                
                if not event_class:
                    # Log warning but proceed with GenericEvent
                    logger.warning(f"Event type '{event_type}' not found in registry. Creating GenericEvent.")
                    return GenericEvent.from_dict(data)
            
            # Ensure metadata exists
            if 'metadata' not in data:
                data['metadata'] = {
                    'event_id': data.get('event_id', str(uuid.uuid4())),
                    'timestamp': data.get('timestamp', datetime.utcnow().isoformat())
                }
            
            return event_class(
                aggregate_id=data['aggregate_id'],
                aggregate_type=data['aggregate_type'],
                event_type=data['event_type'],
                data=data['data'],
                metadata=EventMetadata.from_dict(data['metadata']),
                version=data.get('version', 1)
            )
            
        except Exception as e:
            logger.error(f"Failed to deserialize event: {e}. Data: {data}")
            # Return a generic event instead of crashing
            return GenericEvent.from_dict(data)

class GenericEvent(DomainEvent):
    """Fallback event for unregistered event types."""
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> GenericEvent:
        return cls(
            aggregate_id=data['aggregate_id'],
            aggregate_type=data['aggregate_type'],
            event_type=data.get('event_type', 'unknown_event'),
            data=data['data'],
            metadata=EventMetadata.from_dict(data.get('metadata', {})),
            version=data.get('version', 1)
        )

# ============================================================================
# Persisted Projection with Storage
# ============================================================================

class ProjectionState:
    """Manages projection state with persistence."""
    
    def __init__(self, storage_backend: Any, projection_name: str):
        self.storage = storage_backend
        self.projection_name = projection_name
        self._state: Dict[str, Any] = {}
        self._indexes: Dict[str, Dict[str, Any]] = {}
        self._checkpoint: Dict[str, Any] = {}
        self._loaded = False
    
    async def load(self):
        """Load projection state from storage."""
        if self._loaded:
            return
        
        try:
            # Try to load from storage
            state_data = await self.storage.load_projection_state(self.projection_name)
            if state_data:
                self._state = state_data.get('state', {})
                self._indexes = state_data.get('indexes', {})
                self._checkpoint = state_data.get('checkpoint', {})
                logger.info(f"Loaded projection state for '{self.projection_name}'")
            else:
                logger.info(f"No saved state found for projection '{self.projection_name}'")
            
            self._loaded = True
            
        except Exception as e:
            logger.error(f"Failed to load projection state for '{self.projection_name}': {e}")
            # Start with empty state
    
    async def save(self):
        """Save projection state to storage."""
        try:
            state_data = {
                'state': self._state.copy(),
                'indexes': self._indexes.copy(),
                'checkpoint': self._checkpoint.copy(),
                'saved_at': datetime.utcnow().isoformat(),
                'projection_name': self.projection_name
            }
            
            await self.storage.save_projection_state(self.projection_name, state_data)
            logger.debug(f"Saved projection state for '{self.projection_name}'")
            
        except Exception as e:
            logger.error(f"Failed to save projection state for '{self.projection_name}': {e}")
    
    async def update_state(self, updates: Dict[str, Any]):
        """Update projection state."""
        self._state.update(updates)
        await self.save()
    
    async def update_checkpoint(self, event_id: str, position: int, timestamp: datetime):
        """Update projection checkpoint."""
        self._checkpoint.update({
            'last_event_id': event_id,
            'last_position': position,
            'last_timestamp': timestamp.isoformat(),
            'updated_at': datetime.utcnow().isoformat()
        })
        await self.save()
    
    def get_state(self) -> Dict[str, Any]:
        return self._state.copy()
    
    def get_checkpoint(self) -> Dict[str, Any]:
        return self._checkpoint.copy()
    
    def get_last_position(self) -> int:
        return self._checkpoint.get('last_position', 0)
    
    def get_index(self, index_name: str) -> Dict[str, Any]:
        return self._indexes.get(index_name, {}).copy()
    
    async def update_index(self, index_name: str, updates: Dict[str, Any]):
        """Update a specific index."""
        if index_name not in self._indexes:
            self._indexes[index_name] = {}
        
        self._indexes[index_name].update(updates)
        await self.save()

class PersistedProjection(ABC):
    """Base class for persisted projections."""
    
    def __init__(self, name: str, source_stream: str, storage_backend: Any):
        self.name = name
        self.source_stream = source_stream
        self.state_manager = ProjectionState(storage_backend, name)
        self._lock = asyncio.Lock()
        self._metrics = {
            'processed_events': 0,
            'last_processed': None,
            'started_at': datetime.utcnow().isoformat()
        }
    
    async def initialize(self):
        """Initialize projection by loading saved state."""
        await self.state_manager.load()
        logger.info(f"Initialized projection '{self.name}'")
    
    @abstractmethod
    async def process_event(self, event: DomainEvent):
        """Process an event to update projection state."""
        pass
    
    async def process_events_batch(self, events: List[DomainEvent]):
        """Process a batch of events efficiently."""
        async with self._lock:
            for event in events:
                await self.process_event(event)
            
            # Update metrics
            self._metrics['processed_events'] += len(events)
            if events:
                self._metrics['last_processed'] = events[-1].metadata.timestamp.isoformat()
    
    async def get_state(self) -> Dict[str, Any]:
        """Get current projection state and metrics."""
        state = await self.state_manager.get_state()
        return {
            'state': state,
            'checkpoint': await self.state_manager.get_checkpoint(),
            'metrics': self._metrics.copy(),
            'name': self.name,
            'source_stream': self.source_stream
        }
    
    async def reset(self, confirm: bool = False):
        """Reset projection state (with confirmation)."""
        if not confirm:
            raise ValueError("Reset requires explicit confirmation")
        
        async with self._lock:
            # Create fresh state manager
            self.state_manager = ProjectionState(self.state_manager.storage, self.name)
            self._metrics = {
                'processed_events': 0,
                'last_processed': None,
                'started_at': datetime.utcnow().isoformat()
            }
            
            logger.info(f"Reset projection '{self.name}'")
    
    async def get_checkpoint_position(self) -> int:
        """Get last processed position."""
        return await self.state_manager.get_last_position()
    
    async def save_checkpoint(self, event: DomainEvent, position: int):
        """Save checkpoint after processing event."""
        await self.state_manager.update_checkpoint(
            event.metadata.event_id,
            position,
            event.metadata.timestamp
        )

# ============================================================================
# Enhanced Storage with Projection Persistence
# ============================================================================

class EnhancedStorageWithProjections:
    """Storage backend extension for projection persistence."""
    
    def __init__(self, base_storage: Any):
        self.base_storage = base_storage
        self._init_projection_tables()
    
    def _init_projection_tables(self):
        """Initialize projection persistence tables."""
        # This would be part of the database initialization
        # For simplicity, we'll assume the tables exist
        pass
    
    async def save_projection_state(self, projection_name: str, state_data: Dict[str, Any]):
        """Save projection state to storage."""
        # In real implementation, this would save to a database table
        # For now, we'll simulate with a simple file-based approach
        try:
            import os
            os.makedirs("projection_states", exist_ok=True)
            
            filename = f"projection_states/{projection_name}.json"
            with open(filename, 'w') as f:
                json.dump(state_data, f, indent=2)
            
        except Exception as e:
            logger.error(f"Failed to save projection state for '{projection_name}': {e}")
            # Fallback to in-memory storage
            if not hasattr(self, '_projection_states'):
                self._projection_states = {}
            self._projection_states[projection_name] = state_data
    
    async def load_projection_state(self, projection_name: str) -> Optional[Dict[str, Any]]:
        """Load projection state from storage."""
        try:
            import os
            filename = f"projection_states/{projection_name}.json"
            
            if os.path.exists(filename):
                with open(filename, 'r') as f:
                    return json.load(f)
            
        except Exception as e:
            logger.error(f"Failed to load projection state for '{projection_name}': {e}")
        
        # Fallback to in-memory storage
        if hasattr(self, '_projection_states'):
            return self._projection_states.get(projection_name)
        
        return None
    
    async def get_projection_checkpoint(self, projection_name: str) -> Optional[Dict[str, Any]]:
        """Get projection checkpoint from storage."""
        state = await self.load_projection_state(projection_name)
        return state.get('checkpoint') if state else None
    
    async def delete_projection_state(self, projection_name: str):
        """Delete projection state from storage."""
        try:
            import os
            filename = f"projection_states/{projection_name}.json"
            
            if os.path.exists(filename):
                os.remove(filename)
            
        except Exception as e:
            logger.error(f"Failed to delete projection state for '{projection_name}': {e}")
        
        # Also remove from in-memory storage if exists
        if hasattr(self, '_projection_states'):
            self._projection_states.pop(projection_name, None)

# ============================================================================
# Enhanced Event Processor with Offset Persistence
# ============================================================================

class ProcessorState:
    """Manages event processor state with persistence."""
    
    def __init__(self, storage: Any, processor_name: str):
        self.storage = storage
        self.processor_name = processor_name
        self._state: Dict[str, Any] = {}
        self._loaded = False
    
    async def load(self):
        """Load processor state from storage."""
        if self._loaded:
            return
        
        try:
            state_data = await self.storage.load_processor_state(self.processor_name)
            if state_data:
                self._state = state_data
                logger.info(f"Loaded processor state for '{self.processor_name}'")
            else:
                logger.info(f"No saved state found for processor '{self.processor_name}'")
            
            self._loaded = True
            
        except Exception as e:
            logger.error(f"Failed to load processor state for '{self.processor_name}': {e}")
            # Start with empty state
    
    async def save(self):
        """Save processor state to storage."""
        try:
            await self.storage.save_processor_state(self.processor_name, self._state)
            logger.debug(f"Saved processor state for '{self.processor_name}'")
            
        except Exception as e:
            logger.error(f"Failed to save processor state for '{self.processor_name}': {e}")
    
    def get_offset(self) -> int:
        """Get last processed offset."""
        return self._state.get('last_offset', 0)
    
    async def update_offset(self, offset: int, event_id: Optional[str] = None):
        """Update processor offset."""
        self._state['last_offset'] = offset
        
        if event_id:
            self._state['last_event_id'] = event_id
            self._state['last_updated'] = datetime.utcnow().isoformat()
        
        await self.save()
    
    async def add_processed_event(self, event_id: str):
        """Mark event as processed."""
        if 'processed_events' not in self._state:
            self._state['processed_events'] = set()
        
        self._state['processed_events'].add(event_id)
        
        # Keep only last 1000 events to avoid memory issues
        if len(self._state['processed_events']) > 1000:
            # Convert to list, remove oldest, convert back to set
            events_list = list(self._state['processed_events'])
            self._state['processed_events'] = set(events_list[-1000:])
        
        await self.save()
    
    def is_event_processed(self, event_id: str) -> bool:
        """Check if event was already processed."""
        return event_id in self._state.get('processed_events', set())

class EnhancedEventProcessor:
    """Event processor with offset persistence and enhanced features."""
    
    def __init__(
        self,
        event_store: Any,
        processor_name: str,
        storage_backend: Any,
        max_retries: int = 3,
        batch_size: int = 100,
        poll_interval: float = 0.1
    ):
        self.event_store = event_store
        self.processor_name = processor_name
        self.storage = storage_backend
        self.max_retries = max_retries
        self.batch_size = batch_size
        self.poll_interval = poll_interval
        
        self.handlers: Dict[str, List[Callable]] = defaultdict(list)
        self.state_manager = ProcessorState(storage_backend, processor_name)
        self._is_running = False
        self._task: Optional[asyncio.Task] = None
        self._metrics = {
            'events_processed': 0,
            'events_failed': 0,
            'batches_processed': 0,
            'start_time': datetime.utcnow().isoformat()
        }
    
    async def initialize(self):
        """Initialize processor by loading saved state."""
        await self.state_manager.load()
        logger.info(f"Initialized event processor '{self.processor_name}'")
    
    def register_handler(
        self,
        event_type: str,
        handler: Callable[[DomainEvent], Awaitable[None]],
        priority: int = 0
    ):
        """Register event handler with priority."""
        self.handlers[event_type].append({
            'handler': handler,
            'priority': priority
        })
        
        # Sort by priority (higher priority first)
        self.handlers[event_type].sort(key=lambda x: x['priority'], reverse=True)
    
    async def start(self):
        """Start event processor."""
        if self._is_running:
            logger.warning(f"Processor '{self.processor_name}' is already running")
            return
        
        await self.initialize()
        self._is_running = True
        self._task = asyncio.create_task(self._process_events())
        logger.info(f"Event processor '{self.processor_name}' started")
    
    async def stop(self):
        """Stop event processor gracefully."""
        if not self._is_running:
            logger.warning(f"Processor '{self.processor_name}' is not running")
            return
        
        self._is_running = False
        
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        
        # Save final state
        await self.state_manager.save()
        logger.info(f"Event processor '{self.processor_name}' stopped")
    
    async def _process_events(self):
        """Main event processing loop with offset persistence."""
        while self._is_running:
            try:
                # Get last processed offset
                last_offset = await self.state_manager.get_offset()
                
                # Query new events
                events, metadata = await self.event_store.query(
                    {},
                    limit=self.batch_size,
                    offset=last_offset,
                    sort_by='timestamp',
                    sort_desc=False
                )
                
                if events:
                    await self._process_batch(events)
                    
                    # Update offset
                    new_offset = last_offset + len(events)
                    await self.state_manager.update_offset(new_offset, events[-1].metadata.event_id)
                    
                    self._metrics['batches_processed'] += 1
                
                elif not self._is_running:
                    break
                
                await asyncio.sleep(self.poll_interval)
                
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in event processor '{self.processor_name}': {e}")
                await asyncio.sleep(1)  # Wait before retry
    
    async def _process_batch(self, events: List[DomainEvent]):
        """Process a batch of events."""
        processed_count = 0
        failed_count = 0
        
        for event in events:
            # Check if already processed
            if await self.state_manager.is_event_processed(event.metadata.event_id):
                continue
            
            try:
                await self._process_event_with_retry(event)
                await self.state_manager.add_processed_event(event.metadata.event_id)
                processed_count += 1
                
            except Exception as e:
                logger.error(f"Failed to process event {event.metadata.event_id}: {e}")
                failed_count += 1
        
        # Update metrics
        self._metrics['events_processed'] += processed_count
        self._metrics['events_failed'] += failed_count
        
        if processed_count > 0:
            logger.debug(f"Processed batch: {processed_count} events, {failed_count} failed")
    
    async def _process_event_with_retry(self, event: DomainEvent):
        """Process single event with retry logic."""
        handlers = self.handlers.get(event.event_type, [])
        if not handlers:
            return
        
        last_error = None
        
        for handler_info in handlers:
            handler = handler_info['handler']
            
            for attempt in range(self.max_retries):
                try:
                    await handler(event)
                    return  # Success
                    
                except Exception as e:
                    last_error = e
                    if attempt < self.max_retries - 1:
                        # Exponential backoff
                        delay = 0.1 * (2 ** attempt)
                        await asyncio.sleep(delay)
        
        # All retries failed
        if last_error:
            raise last_error
    
    async def get_stats(self) -> Dict[str, Any]:
        """Get processor statistics."""
        return {
            'processor_name': self.processor_name,
            'is_running': self._is_running,
            'metrics': self._metrics.copy(),
            'state': {
                'last_offset': await self.state_manager.get_offset(),
                'processed_count': self._metrics['events_processed'],
                'handler_count': sum(len(h) for h in self.handlers.values())
            }
        }
    
    async def reprocess_from_offset(self, new_offset: int):
        """Reprocess events from a specific offset."""
        if self._is_running:
            await self.stop()
        
        await self.state_manager.update_offset(new_offset)
        logger.info(f"Reset processor '{self.processor_name}' to offset {new_offset}")

# ============================================================================
# Advanced Event Store Features
# ============================================================================

class EventStoreWithAdvancedFeatures:
    """Enhanced event store with all advanced features."""
    
    def __init__(
        self,
        storage: Any,
        snapshot_threshold: int = 50,
        enable_projection: bool = True,
        max_retries: int = 3,
        enable_metrics: bool = True
    ):
        self.storage = storage
        self.snapshot_threshold = snapshot_threshold
        self.enable_projection = enable_projection
        self.max_retries = max_retries
        
        # Core components
        self._event_bus: Dict[str, List[Callable]] = defaultdict(list)
        self._subscriptions: Dict[str, Dict[str, Any]] = {}
        self._subscription_lock = asyncio.Lock()
        
        # Enhanced projections
        self._projections: Dict[str, PersistedProjection] = {}
        self._projection_tasks: Dict[str, asyncio.Task] = {}
        
        # Event processors
        self._processors: Dict[str, EnhancedEventProcessor] = {}
        
        # Caching
        self._cache: Dict[str, Tuple[Any, float]] = {}
        self._cache_ttl = 3600  # 1 hour
        
        # Metrics
        self.metrics_enabled = enable_metrics
        if enable_metrics:
            self._metrics = {
                'operations': defaultdict(int),
                'errors': defaultdict(int),
                'timings': defaultdict(list)
            }
        
        # State
        self._is_running = False
    
    async def start(self):
        """Start all event store services."""
        if self._is_running:
            return
        
        self._is_running = True
        
        # Initialize projections
        if self.enable_projection:
            for projection in self._projections.values():
                await projection.initialize()
                await self._start_projection(projection)
        
        # Start processors
        for processor in self._processors.values():
            await processor.start()
        
        logger.info("Event store with advanced features started")
    
    async def stop(self):
        """Stop all event store services gracefully."""
        if not self._is_running:
            return
        
        self._is_running = False
        
        # Stop projections
        for task in self._projection_tasks.values():
            task.cancel()
        
        # Stop processors
        for processor in self._processors.values():
            await processor.stop()
        
        # Wait for tasks
        tasks = list(self._projection_tasks.values())
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        
        logger.info("Event store stopped")
    
    async def save(self, aggregate: Any, expected_version: Optional[int] = None) -> List[DomainEvent]:
        """Save aggregate with advanced features."""
        start_time = time.time()
        
        try:
            events = aggregate.uncommitted_events
            if not events:
                return []
            
            # Concurrency check
            if expected_version is not None:
                current_version = await self._get_aggregate_version(aggregate.id)
                if current_version != expected_version:
                    raise ConcurrencyError(
                        f"Version conflict: expected {expected_version}, got {current_version}"
                    )
            
            # Save with retry
            for attempt in range(self.max_retries):
                try:
                    await self.storage.save_events(events)
                    break
                except Exception as e:
                    if attempt == self.max_retries - 1:
                        raise
                    await asyncio.sleep(0.1 * (2 ** attempt))
            
            # Snapshot
            if aggregate.version % self.snapshot_threshold == 0:
                from .snapshot import Snapshot
                snapshot = Snapshot.from_aggregate(aggregate, compress=True)
                await self.storage.save_snapshot(snapshot)
            
            aggregate.clear_uncommitted_events()
            
            # Publish
            await self._publish_events(events)
            
            # Update cache
            await self._update_cache(aggregate)
            
            # Record metrics
            if self.metrics_enabled:
                self._record_operation('save', time.time() - start_time)
            
            return events
            
        except Exception as e:
            if self.metrics_enabled:
                self._record_error('save', type(e).__name__)
            raise
    
    # Enhanced projection management
    async def register_persisted_projection(self, projection: PersistedProjection):
        """Register a persisted projection."""
        self._projections[projection.name] = projection
        
        if self._is_running and self.enable_projection:
            await projection.initialize()
            await self._start_projection(projection)
    
    async def _start_projection(self, projection: PersistedProjection):
        """Start persisted projection processing."""
        if projection.name in self._projection_tasks:
            return
        
        task = asyncio.create_task(self._run_persisted_projection(projection))
        self._projection_tasks[projection.name] = task
    
    async def _run_persisted_projection(self, projection: PersistedProjection):
        """Run persisted projection with checkpointing."""
        try:
            last_checkpoint = await projection.get_checkpoint_position()
            
            while self._is_running:
                try:
                    # Query events from last checkpoint
                    events, _ = await self.storage.query_events(
                        {'aggregate_type': projection.source_stream},
                        limit=100,
                        offset=last_checkpoint,
                        sort_by='timestamp',
                        sort_desc=False
                    )
                    
                    if events:
                        await projection.process_events_batch(events)
                        
                        # Update checkpoint
                        last_checkpoint += len(events)
                        if events:
                            await projection.save_checkpoint(events[-1], last_checkpoint)
                    
                    await asyncio.sleep(0.1)
                    
                except asyncio.CancelledError:
                    break
                except Exception as e:
                    logger.error(f"Error in projection {projection.name}: {e}")
                    await asyncio.sleep(1)
        
        except asyncio.CancelledError:
            pass
    
    # Event processor management
    async def register_processor(self, processor: EnhancedEventProcessor):
        """Register an event processor."""
        self._processors[processor.processor_name] = processor
        
        if self._is_running:
            await processor.start()
    
    # Advanced querying
    async def advanced_query(
        self,
        query_params: Dict[str, Any],
        include_aggregates: bool = False,
        include_projections: bool = False
    ) -> Dict[str, Any]:
        """Advanced query with multiple data sources."""
        result = {}
        
        # Query events
        events, metadata = await self.storage.query_events(query_params)
        result['events'] = {
            'data': [e.to_dict() for e in events],
            'metadata': metadata
        }
        
        # Include aggregates if requested
        if include_aggregates:
            aggregates = {}
            for event in events:
                if event.aggregate_id not in aggregates:
                    try:
                        # This would need aggregate class resolution
                        # For now, just include basic info
                        aggregates[event.aggregate_id] = {
                            'id': event.aggregate_id,
                            'type': event.aggregate_type,
                            'version': event.version
                        }
                    except:
                        pass
            result['aggregates'] = aggregates
        
        # Include projections if requested
        if include_projections:
            projection_data = {}
            for projection in self._projections.values():
                if projection.source_stream == query_params.get('aggregate_type'):
                    state = await projection.get_state()
                    projection_data[projection.name] = state
            result['projections'] = projection_data
        
        return result
    
    # Utility methods
    def _record_operation(self, operation: str, duration: float):
        """Record operation metrics."""
        self._metrics['operations'][operation] += 1
        self._metrics['timings'][operation].append(duration)
        
        if len(self._metrics['timings'][operation]) > 1000:
            self._metrics['timings'][operation].pop(0)
    
    def _record_error(self, operation: str, error_type: str):
        """Record error metrics."""
        self._metrics['errors'][f"{operation}_{error_type}"] += 1
    
    async def _get_aggregate_version(self, aggregate_id: str) -> int:
        """Get aggregate version."""
        events, _ = await self.storage.query_events(
            {'aggregate_id': aggregate_id},
            limit=1,
            sort_by='version',
            sort_desc=True
        )
        return events[0].version if events else 0
    
    async def _update_cache(self, aggregate: Any):
        """Update aggregate cache."""
        cache_key = f"{aggregate.__class__.__name__}:{aggregate.id}"
        self._cache[cache_key] = (aggregate, time.time())
        
        # Clean old cache entries
        current_time = time.time()
        keys_to_remove = [
            key for key, (_, timestamp) in self._cache.items()
            if current_time - timestamp > self._cache_ttl
        ]
        
        for key in keys_to_remove:
            del self._cache[key]
    
    async def _publish_events(self, events: List[DomainEvent]):
        """Publish events to all subscribers."""
        for event in events:
            handlers = self._event_bus.get(event.event_type, [])
            for handler in handlers:
                try:
                    handler(event)
                except Exception as e:
                    logger.error(f"Error in event handler: {e}")
    
    async def get_system_status(self) -> Dict[str, Any]:
        """Get comprehensive system status."""
        return {
            'status': 'running' if self._is_running else 'stopped',
            'components': {
                'projections': {
                    'count': len(self._projections),
                    'running': len(self._projection_tasks),
                    'names': list(self._projections.keys())
                },
                'processors': {
                    'count': len(self._processors),
                    'running': sum(1 for p in self._processors.values() if p._is_running),
                    'names': list(self._processors.keys())
                },
                'subscriptions': {
                    'count': len(self._subscriptions),
                    'active': len(self._subscriptions)
                }
            },
            'metrics': self._metrics if self.metrics_enabled else None,
            'timestamp': datetime.utcnow().isoformat()
        }

# ============================================================================
# Example Implementations
# ============================================================================

# Example of a persisted projection
class PersistedOrderProjection(PersistedProjection):
    """Persisted order projection with complex business logic."""
    
    def __init__(self, storage_backend: Any):
        super().__init__(
            name="persisted_order_projection",
            source_stream="Order",
            storage_backend=storage_backend
        )
    
    async def process_event(self, event: DomainEvent):
        """Process order events with persisted state."""
        async with self._lock:
            # Update main state
            aggregate_id = event.aggregate_id
            
            # Get current state
            state = await self.state_manager.get_state()
            
            if aggregate_id not in state:
                state[aggregate_id] = {
                    'id': aggregate_id,
                    'type': event.aggregate_type,
                    'created_at': event.metadata.timestamp.isoformat(),
                    'events': []
                }
            
            # Update aggregate state
            agg_state = state[aggregate_id]
            agg_state.update(event.data)
            agg_state['updated_at'] = event.metadata.timestamp.isoformat()
            agg_state['version'] = event.version
            agg_state['events'].append({
                'type': event.event_type,
                'timestamp': event.metadata.timestamp.isoformat(),
                'data': event.data
            })
            
            # Keep only recent events
            if len(agg_state['events']) > 100:
                agg_state['events'] = agg_state['events'][-100:]
            
            # Save updated state
            await self.state_manager.update_state(state)
            
            # Update indexes
            await self._update_indexes(event)
            
            # Update metrics
            self._metrics['processed_events'] += 1
    
    async def _update_indexes(self, event: DomainEvent):
        """Update projection indexes."""
        # Index by customer
        if 'customer_id' in event.data:
            customer_index = await self.state_manager.get_index('by_customer')
            customer_id = event.data['customer_id']
            
            if customer_id not in customer_index:
                customer_index[customer_id] = []
            
            if event.aggregate_id not in customer_index[customer_id]:
                customer_index[customer_id].append(event.aggregate_id)
            
            await self.state_manager.update_index('by_customer', customer_index)
        
        # Index by status
        if 'status' in event.data:
            status_index = await self.state_manager.get_index('by_status')
            status = event.data['status']
            
            if status not in status_index:
                status_index[status] = []
            
            if event.aggregate_id not in status_index[status]:
                status_index[status].append(event.aggregate_id)
            
            await self.state_manager.update_index('by_status', status_index)
    
    async def get_orders_by_customer(self, customer_id: str) -> List[Dict[str, Any]]:
        """Get all orders for a customer."""
        customer_index = await self.state_manager.get_index('by_customer')
        order_ids = customer_index.get(customer_id, [])
        
        state = await self.state_manager.get_state()
        return [state.get(order_id, {}) for order_id in order_ids if order_id in state]
    
    async def get_orders_by_status(self, status: str) -> List[Dict[str, Any]]:
        """Get all orders with a specific status."""
        status_index = await self.state_manager.get_index('by_status')
        order_ids = status_index.get(status, [])
        
        state = await self.state_manager.get_state()
        return [state.get(order_id, {}) for order_id in order_ids if order_id in state]

# Example event processor with offset persistence
async def order_created_handler(event: DomainEvent):
    """Example event handler."""
    logger.info(f"Processing order created: {event.aggregate_id}")
    # Business logic here
    await asyncio.sleep(0.01)  # Simulate processing

async def order_paid_handler(event: DomainEvent):
    """Example event handler."""
    logger.info(f"Processing order paid: {event.aggregate_id}")
    # Business logic here
    await asyncio.sleep(0.01)  # Simulate processing

# ============================================================================
# Demo for Part 3
# ============================================================================

async def demo_part3():
    """Demonstrate Part 3 advanced features."""
    print("=" * 80)
    print("PART 3: ADVANCED FEATURES DEMONSTRATION")
    print("=" * 80)
    
    try:
        # Import from previous parts
        from part1_storage import EnhancedSQLiteStorage
        from part2_event_store import EventStore, DomainEvent, OrderCreated, OrderPaid
        
        # 1. Initialize event registry
        print("\n1. Initializing event registry...")
        EventRegistry.register_all_domain_events()
        
        # 2. Create enhanced storage
        print("\n2. Creating enhanced storage...")
        base_storage = EnhancedSQLiteStorage(":memory:")
        enhanced_storage = EnhancedStorageWithProjections(base_storage)
        
        # 3. Create event store with advanced features
        print("\n3. Creating advanced event store...")
        event_store = EventStoreWithAdvancedFeatures(
            storage=enhanced_storage,
            snapshot_threshold=3,
            enable_projection=True,
            enable_metrics=True
        )
        
        # 4. Create and register persisted projection
        print("\n4. Creating persisted projection...")
        order_projection = PersistedOrderProjection(enhanced_storage)
        await event_store.register_persisted_projection(order_projection)
        
        # 5. Create and register event processor
        print("\n5. Creating event processor with offset persistence...")
        processor = EnhancedEventProcessor(
            event_store=event_store,
            processor_name="order_processor",
            storage_backend=enhanced_storage,
            max_retries=3,
            batch_size=10
        )
        
        processor.register_handler("order_created", order_created_handler, priority=10)
        processor.register_handler("order_paid", order_paid_handler, priority=5)
        
        await event_store.register_processor(processor)
        
        # 6. Start the system
        print("\n6. Starting system...")
        await event_store.start()
        
        # 7. Create test data
        print("\n7. Creating test orders...")
        
        for i in range(5):
            # Create order aggregate (simplified for demo)
            order_created = OrderCreated(
                aggregate_id=f"order-{i:03d}",
                aggregate_type="Order",
                event_type="order_created",
                data={
                    "customer_id": f"customer-{i % 2:03d}",
                    "amount": (i + 1) * 25.50,
                    "items": [{"product_id": f"prod-{j}", "quantity": j + 1} for j in range(i + 1)],
                    "status": "created"
                }
            )
            
            # Save events directly (in real scenario, use aggregate.save())
            await enhanced_storage.base_storage.save_events([order_created])
            
            print(f"  Created order {order_created.aggregate_id}")
            
            # Process payment for some orders
            if i < 3:
                order_paid = OrderPaid(
                    aggregate_id=f"order-{i:03d}",
                    aggregate_type="Order",
                    event_type="order_paid",
                    data={
                        "payment_id": f"payment-{i:03d}",
                        "amount": (i + 1) * 25.50,
                        "status": "paid"
                    }
                )
                
                await enhanced_storage.base_storage.save_events([order_paid])
                print(f"  Processed payment for order {order_paid.aggregate_id}")
        
        # Wait for processing
        print("\n8. Waiting for processing...")
        await asyncio.sleep(1)
        
        # 9. Query projection data
        print("\n9. Querying persisted projection...")
        
        # Get orders by customer
        customer_orders = await order_projection.get_orders_by_customer("customer-000")
        print(f"  Customer 000 has {len(customer_orders)} orders")
        
        # Get orders by status
        paid_orders = await order_projection.get_orders_by_status("paid")
        print(f"  There are {len(paid_orders)} paid orders")
        
        # 10. Get processor stats
        print("\n10. Getting processor statistics...")
        processor_stats = await processor.get_stats()
        print(f"  Processor stats: {processor_stats['state']['processed_count']} events processed")
        
        # 11. Get system status
        print("\n11. Getting system status...")
        system_status = await event_store.get_system_status()
        print(f"  System status: {system_status['status']}")
        print(f"  Active projections: {len(system_status['components']['projections']['names'])}")
        
        # 12. Demonstrate advanced query
        print("\n12. Demonstrating advanced query...")
        query_result = await event_store.advanced_query(
            {'aggregate_type': 'Order'},
            include_aggregates=True,
            include_projections=True
        )
        print(f"  Query returned {len(query_result['events']['data'])} events")
        
        # 13. Cleanup
        print("\n13. Cleaning up...")
        await event_store.stop()
        
        print("\n" + "=" * 80)
        print("PART 3 DEMO COMPLETE")
        print("=" * 80)
        
    except Exception as e:
        print(f"\nError: {e}")
        import traceback
        traceback.print_exc()

# ============================================================================
# Complete System Integration
# ============================================================================

class CompleteEventStoreSystem:
    """Complete event store system integrating all parts."""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self._components = {}
        self._initialized = False
    
    async def initialize(self):
        """Initialize complete system."""
        if self._initialized:
            return
        
        try:
            # 1. Initialize storage (Part 1)
            from part1_storage import EnhancedSQLiteStorage
            storage = EnhancedSQLiteStorage(
                db_path=self.config.get('db_path', 'events.db'),
                max_connections=self.config.get('max_connections', 10)
            )
            
            enhanced_storage = EnhancedStorageWithProjections(storage)
            self._components['storage'] = enhanced_storage
            
            # 2. Initialize event registry
            EventRegistry.register_all_domain_events()
            
            # 3. Initialize event store (Part 2 + Part 3)
            event_store = EventStoreWithAdvancedFeatures(
                storage=enhanced_storage,
                snapshot_threshold=self.config.get('snapshot_threshold', 50),
                enable_projection=self.config.get('enable_projection', True),
                max_retries=self.config.get('max_retries', 3),
                enable_metrics=self.config.get('enable_metrics', True)
            )
            self._components['event_store'] = event_store
            
            # 4. Initialize projections
            projections_config = self.config.get('projections', [])
            for proj_config in projections_config:
                proj_class = self._import_class(proj_config['class'])
                projection = proj_class(enhanced_storage)
                await event_store.register_persisted_projection(projection)
                self._components[f"projection_{projection.name}"] = projection
            
            # 5. Initialize processors
            processors_config = self.config.get('processors', [])
            for proc_config in processors_config:
                processor = EnhancedEventProcessor(
                    event_store=event_store,
                    processor_name=proc_config['name'],
                    storage_backend=enhanced_storage,
                    max_retries=proc_config.get('max_retries', 3),
                    batch_size=proc_config.get('batch_size', 100)
                )
                
                # Register handlers
                for handler_config in proc_config.get('handlers', []):
                    handler_func = self._import_function(handler_config['function'])
                    processor.register_handler(
                        handler_config['event_type'],
                        handler_func,
                        priority=handler_config.get('priority', 0)
                    )
                
                await event_store.register_processor(processor)
                self._components[f"processor_{processor.processor_name}"] = processor
            
            self._initialized = True
            logger.info("Complete event store system initialized")
            
        except Exception as e:
            logger.error(f"Failed to initialize system: {e}")
            raise
    
    async def start(self):
        """Start complete system."""
        if not self._initialized:
            await self.initialize()
        
        event_store = self._components['event_store']
        await event_store.start()
        logger.info("Complete event store system started")
    
    async def stop(self):
        """Stop complete system."""
        event_store = self._components.get('event_store')
        if event_store:
            await event_store.stop()
            logger.info("Complete event store system stopped")
    
    def get_component(self, component_name: str) -> Any:
        """Get a system component by name."""
        return self._components.get(component_name)
    
    def _import_class(self, class_path: str) -> Type:
        """Dynamically import a class."""
        module_name, class_name = class_path.rsplit('.', 1)
        module = __import__(module_name, fromlist=[class_name])
        return getattr(module, class_name)
    
    def _import_function(self, func_path: str) -> Callable:
        """Dynamically import a function."""
        module_name, func_name = func_path.rsplit('.', 1)
        module = __import__(module_name, fromlist=[func_name])
        return getattr(module, func_name)
    
    async def get_system_info(self) -> Dict[str, Any]:
        """Get comprehensive system information."""
        if not self._initialized:
            return {'status': 'not_initialized'}
        
        event_store = self._components['event_store']
        status = await event_store.get_system_status()
        
        return {
            'status': 'running' if event_store._is_running else 'stopped',
            'components': {
                'storage': 'initialized' if 'storage' in self._components else 'not_found',
                'event_store': status,
                'projections': len([c for c in self._components.keys() if c.startswith('projection_')]),
                'processors': len([c for c in self._components.keys() if c.startswith('processor_')])
            },
            'config': {
                'snapshot_threshold': self.config.get('snapshot_threshold'),
                'enable_projection': self.config.get('enable_projection'),
                'max_retries': self.config.get('max_retries')
            }
        }

# ============================================================================
# Main Execution
# ============================================================================

async def main():
    """Main demonstration of complete system."""
    print("=" * 80)
    print("COMPLETE EVENT STORE SYSTEM DEMONSTRATION")
    print("=" * 80)
    
    try:
        # Configuration for complete system
        config = {
            'db_path': ':memory:',
            'max_connections': 5,
            'snapshot_threshold': 10,
            'enable_projection': True,
            'max_retries': 3,
            'enable_metrics': True,
            'projections': [
                {
                    'class': '__main__.PersistedOrderProjection'
                }
            ],
            'processors': [
                {
                    'name': 'order_processor',
                    'max_retries': 3,
                    'batch_size': 10,
                    'handlers': [
                        {
                            'event_type': 'order_created',
                            'function': '__main__.order_created_handler',
                            'priority': 10
                        },
                        {
                            'event_type': 'order_paid',
                            'function': '__main__.order_paid_handler',
                            'priority': 5
                        }
                    ]
                }
            ]
        }
        
        # Create and run complete system
        print("\n1. Creating complete system...")
        system = CompleteEventStoreSystem(config)
        
        print("\n2. Starting system...")
        await system.start()
        
        # Simulate some activity
        await asyncio.sleep(0.5)
        
        print("\n3. Getting system info...")
        system_info = await system.get_system_info()
        print(f"   System status: {system_info['status']}")
        print(f"   Projections: {system_info['components']['projections']}")
        print(f"   Processors: {system_info['components']['processors']}")
        
        print("\n4. Stopping system...")
        await system.stop()
        
        print("\n" + "=" * 80)
        print("COMPLETE DEMONSTRATION FINISHED")
        print("=" * 80)
        
    except Exception as e:
        print(f"\nError in main: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    # Run demos
    asyncio.run(demo_part3())
    asyncio.run(main())