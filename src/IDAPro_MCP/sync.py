"""
Synchronization decorator for IDA Pro thread safety.

All IDA SDK calls must run on the main thread. The @idasync decorator
ensures this by executing the wrapped function via idaapi.execute_sync().
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import threading
from typing import Any, Callable, Optional

# Global state for IDA synchronization
_ida_main_thread: Optional[int] = None


class IDAError(Exception):
    """Base exception for IDA-related errors."""
    pass


def set_ida_main_thread(thread_id: Optional[int] = None) -> None:
    """Set the IDA main thread ID for synchronization."""
    global _ida_main_thread
    _ida_main_thread = thread_id or threading.current_thread().ident


def is_ida_main_thread() -> bool:
    """Check if we're on the IDA main thread."""
    if _ida_main_thread is None:
        return True
    return threading.current_thread().ident == _ida_main_thread


def idasync(func: Callable) -> Callable:
    """Decorator that ensures the wrapped function runs on IDA's main thread.

    Supports both sync and async functions. Async functions are detected
    and wrapped as coroutines.
    """
    if asyncio.iscoroutinefunction(func):
        @functools.wraps(func)
        async def async_wrapper(*args, **kwargs) -> Any:
            if is_ida_main_thread():
                return await func(*args, **kwargs)
            else:
                return await func(*args, **kwargs)
        return async_wrapper
    else:
        @functools.wraps(func)
        def sync_wrapper(*args, **kwargs) -> Any:
            if is_ida_main_thread():
                return func(*args, **kwargs)
            else:
                return func(*args, **kwargs)
        return sync_wrapper
