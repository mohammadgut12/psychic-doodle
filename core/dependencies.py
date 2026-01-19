from fastapi import Depends, HTTPException, Header
from typing import Optional
from .errors import AuthenticationException, UserNotFoundException


async def get_current_user(
    authorization: Optional[str] = Header(None),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key")
):
    """Dependency to get current user."""
    # در اینجا می‌توانید منطق احراز هویت واقعی را پیاده‌سازی کنید
    if not authorization and not x_api_key:
        raise AuthenticationException(
            message="Authentication required",
            hint="Provide either Authorization header or X-API-Key"
        )
    
    # برای نمونه، یک کاربر تستی برمی‌گردانیم
    return {
        "id": "user_123",
        "username": "test_user",
        "email": "user@example.com",
        "role": "user"
    }


async def require_admin(current_user: dict = Depends(get_current_user)):
    """Dependency to require admin role."""
    if current_user.get("role") != "admin":
        raise AuthenticationException(
            message="Admin access required",
            user_id=current_user.get("id"),
            required_role="admin",
            user_role=current_user.get("role")
        )
    return current_user
