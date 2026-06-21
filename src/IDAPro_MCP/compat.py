"""
IDA version compatibility shims.

Provides compatibility layers for IDA Pro 8.3 through 9.3.
"""

from __future__ import annotations

import sys
from typing import Any, Optional


# IDA version detection
IDA_VERSION: Optional[str] = None
IDA_MAJOR: int = 0
IDA_MINOR: int = 0


def detect_ida_version() -> str:
    """Detect the current IDA Pro version."""
    global IDA_VERSION, IDA_MAJOR, IDA_MINOR

    try:
        import ida_ida
        ver = ida_ida.get_kernel_version()
        IDA_VERSION = ver
        parts = ver.split(".")
        IDA_MAJOR = int(parts[0])
        IDA_MINOR = int(parts[1]) if len(parts) > 1 else 0
        return ver
    except ImportError:
        return "0.0"


def is_ida_available() -> bool:
    """Check if IDA Pro is available (running inside IDA)."""
    try:
        import ida_ida
        return True
    except ImportError:
        return False


def is_ida_ge(major: int, minor: int = 0) -> bool:
    """Check if IDA version is >= specified version."""
    if IDA_MAJOR == 0:
        detect_ida_version()
    return (IDA_MAJOR, IDA_MINOR) >= (major, minor)


def is_ida_lt(major: int, minor: int = 0) -> bool:
    """Check if IDA version is < specified version."""
    if IDA_MAJOR == 0:
        detect_ida_version()
    return (IDA_MAJOR, IDA_MINOR) < (major, minor)


# Function name compatibility
def get_func_name(func: Any) -> Optional[str]:
    """Get function name with version compatibility."""
    if is_ida_ge(8, 5):
        try:
            return func.get_name()
        except AttributeError:
            pass
    import ida_funcs
    return ida_funcs.get_func_name(func.start_ea)


def get_func_prototype(func: Any) -> Optional[Any]:
    """Get function prototype with version compatibility."""
    if is_ida_ge(8, 5):
        try:
            return func.get_prototype()
        except AttributeError:
            pass
    import ida_typeinf
    tif = ida_typeinf.tinfo_t()
    if ida_typeinf.get_tinfo(tif, func.start_ea):
        return tif
    return None


# Entry point compatibility
_entry_mod = None


def _get_entry_mod():
    global _entry_mod
    if _entry_mod is None:
        import ida_entry as m
        _entry_mod = m
    return _entry_mod


def get_entry_qty() -> int:
    return _get_entry_mod().get_entry_qty()


def get_entry_ordinal(idx: int) -> int:
    return _get_entry_mod().get_entry_ordinal(idx)


def get_entry(ordinal: int) -> int:
    return _get_entry_mod().get_entry(ordinal)


def get_entry_name(ordinal: int) -> Optional[str]:
    return _get_entry_mod().get_entry_name(ordinal)


# Ordinal limit compatibility
def get_ordinal_limit(til: Any = None) -> int:
    """Get the ordinal limit for a type library."""
    import ida_typeinf
    if til is None:
        til = ida_typeinf.get_idtil()
    if is_ida_ge(8, 4):
        return ida_typeinf.get_ordinal_limit(til)
    return til.get_ordinal_limit()
