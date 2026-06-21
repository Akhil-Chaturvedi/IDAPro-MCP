"""
Shared utility functions for the IDAPro-MCP server.
"""

from __future__ import annotations

import re
from typing import Any, Optional


def parse_address(addr: str) -> int:
    """Parse an address string to an integer.

    Supports hex (0x...), decimal, and named addresses.
    Raises ValueError if the address cannot be parsed.
    """
    if not addr:
        raise ValueError("Empty address string")

    # Try hex
    if addr.startswith("0x") or addr.startswith("0X"):
        try:
            return int(addr, 16)
        except ValueError:
            raise ValueError(f"Invalid hex address: {addr}")

    # Try decimal
    try:
        return int(addr)
    except ValueError:
        pass

    # If it looks like a name (not a number), return it as-is
    # The IDA layer will resolve it
    if re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', addr):
        return 0  # Will be resolved by IDA

    raise ValueError(f"Cannot parse address: {addr}")


def normalize_list_input(value: Any) -> list[str]:
    """Normalize input to a list of strings.

    Accepts:
    - A single string
    - A list of strings
    - A comma-separated string
    - None (returns empty list)
    """
    if value is None:
        return []
    if isinstance(value, str):
        # Check if comma-separated
        if "," in value:
            return [s.strip() for s in value.split(",") if s.strip()]
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def normalize_dict_list(value: Any) -> list[dict]:
    """Normalize input to a list of dicts.

    Accepts:
    - A single dict
    - A list of dicts
    - None (returns empty list)
    """
    if value is None:
        return []
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [dict(v) for v in value]
    return [dict(value)]


def looks_like_address(value: str) -> bool:
    """Check if a string looks like a memory address."""
    if not value:
        return False
    if value.startswith("0x") or value.startswith("0X"):
        try:
            int(value, 16)
            return True
        except ValueError:
            return False
    try:
        int(value)
        return True
    except ValueError:
        return False


def hex_or_str(value: Any) -> str:
    """Convert a value to hex string if it's an int, otherwise str."""
    if isinstance(value, int):
        return hex(value)
    return str(value)


def generate_instance_id() -> str:
    """Generate a short random instance ID (4 characters)."""
    import random
    import string
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=4))
