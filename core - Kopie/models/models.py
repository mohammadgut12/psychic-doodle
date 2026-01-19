from typing import Optional
from datetime import datetime, timezone
from sqlmodel import SQLModel, Field
from pydantic import EmailStr


class User(SQLModel, table=True):
    """User model for the application."""
    
    __tablename__ = "users"
    
    id: Optional[int] = Field(default=None, primary_key=True)
    email: EmailStr = Field(index=True, unique=True, nullable=False)  # استفاده از EmailStr برای validation
    full_name: Optional[str] = None
    hashed_password: str = Field(nullable=False)
    is_active: bool = Field(default=True)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)  # استفاده از timezone
    )
    updated_at: Optional[datetime] = Field(default=None)
    
    class Config:
        arbitrary_types_allowed = True
