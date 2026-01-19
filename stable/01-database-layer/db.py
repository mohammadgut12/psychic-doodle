from typing import Generator, Optional
from contextlib import contextmanager
from sqlmodel import SQLModel, create_engine, Session, select
from pydantic import BaseSettings   # ← اصلاح شد
import logging
from functools import lru_cache

logger = logging.getLogger(__name__)


class DatabaseSettings(BaseSettings):
    """Database configuration settings."""
    
    database_url: str = "sqlite:///./mofa.db"
    echo_sql: bool = False
    pool_size: int = 20
    max_overflow: int = 30
    pool_timeout: int = 30
    pool_recycle: int = 3600
    
    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False


@lru_cache()
def get_settings() -> DatabaseSettings:
    """Get cached settings instance."""
    return DatabaseSettings()


# Create database engine
def create_database_engine(settings: Optional[DatabaseSettings] = None):
    """Create SQLAlchemy engine with configuration."""
    if settings is None:
        settings = get_settings()
    
    # SQLite specific configuration
    connect_args = {}
    if settings.database_url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}
    
    engine = create_engine(
        url=settings.database_url,
        echo=settings.echo_sql,
        future=True,
        pool_size=settings.pool_size,
        max_overflow=settings.max_overflow,
        pool_timeout=settings.pool_timeout,
        pool_recycle=settings.pool_recycle,
        connect_args=connect_args
    )
    
    logger.info(f"Database engine created for: {settings.database_url}")
    return engine


# Global engine instance
engine = create_database_engine()


@contextmanager
def get_db_session() -> Generator[Session, None, None]:
    """Context manager for database sessions."""
    session = Session(engine)
    try:
        yield session
        session.commit()
    except Exception as e:
        session.rollback()
        logger.error(f"Database session error: {e}", exc_info=True)
        raise
    finally:
        session.close()


def get_session() -> Generator[Session, None, None]:
    """Dependency for FastAPI dependency injection."""
    with get_db_session() as session:
        yield session


def init_database() -> None:
    """Initialize database by creating all tables."""
    from core import models  # Import models to register them
    
    logger.info("Initializing database...")
    
    try:
        SQLModel.metadata.create_all(engine)
        logger.info("Database tables created successfully")
    except Exception as e:
        logger.error(f"Failed to create database tables: {e}", exc_info=True)
        raise


def drop_database() -> None:
    """Drop all database tables (for testing/development)."""
    logger.warning("Dropping all database tables...")
    
    try:
        SQLModel.metadata.drop_all(engine)
        logger.warning("All database tables dropped")
    except Exception as e:
        logger.error(f"Failed to drop database tables: {e}", exc_info=True)
        raise


def health_check() -> bool:
    """Check database connection health."""
    try:
        with Session(engine) as session:
            # Simple query to test connection
            session.execute(select(1))
        logger.debug("Database health check: OK")
        return True
    except Exception as e:
        logger.error(f"Database health check failed: {e}")
        return False


__all__ = [
    "DatabaseSettings",
    "engine",
    "get_session",
    "get_db_session",
    "init_database",
    "drop_database",
    "health_check"
]
