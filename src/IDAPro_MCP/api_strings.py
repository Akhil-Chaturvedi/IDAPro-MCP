"""
Expanded Strings API — tools for listing, querying, and managing strings.
"""

from __future__ import annotations

from typing import Annotated, Any

from .framework import tool, check_loading
from .router.router import ToolRouter
from .sync import idasync


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


@tool
@idasync
async def get_strings(
    limit: Annotated[int, "Maximum number of strings to return (default: 100)"] = 100,
    offset: Annotated[int, "Starting offset (default: 0)"] = 0,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """List all strings in the binary with their addresses and values."""
    # Ensure int types (MCP protocol may pass strings)
    offset = int(offset)
    limit = int(limit)
    router = _get_router()
    all_strings = await router.route_call("get_strings", instance_id=instance_id or None)
    loading = check_loading(all_strings)
    if loading:
        return loading
    if not all_strings:
        return []
    return all_strings[offset:offset + limit]


@tool
@idasync
async def get_strings_in_range(
    start: Annotated[str, "Start address (hex)"],
    end: Annotated[str, "End address (hex, exclusive)"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all strings in an address range."""
    router = _get_router()
    return await router.route_call("get_strings_in_range", start, end, instance_id=instance_id or None)


@tool
@idasync
async def get_string_count(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> int:
    """Get the total number of strings in the binary."""
    strings = await get_strings(limit=100000, instance_id=instance_id)
    return len(strings)


@tool
@idasync
async def get_string_at(
    addr: Annotated[str, "Address to get string at"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the string at a specific address."""
    return await get_string(addr, instance_id=instance_id)


@tool
@idasync
async def search_strings(
    query: Annotated[str, "Text to search for in strings"],
    case_sensitive: Annotated[bool, "Case-sensitive search"] = False,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Search for strings containing specific text."""
    all_strings = await get_strings(limit=100000, instance_id=instance_id)
    if not case_sensitive:
        query = query.lower()
        return [s for s in all_strings if query in s.get("value", "").lower()]
    return [s for s in all_strings if query in s.get("value", "")]


@tool
@idasync
async def get_strings_by_length(
    min_length: Annotated[int, "Minimum string length"] = 1,
    max_length: Annotated[int, "Maximum string length (0 = no limit)"] = 0,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get strings filtered by length."""
    all_strings = await get_strings(limit=100000, instance_id=instance_id)
    results = []
    for s in all_strings:
        length = len(s.get("value", ""))
        if length >= min_length:
            if max_length == 0 or length <= max_length:
                results.append(s)
    return results


@tool
@idasync
async def get_ascii_strings(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all ASCII strings in the binary."""
    return await get_strings(instance_id=instance_id)


@tool
@idasync
async def get_unicode_strings(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all Unicode (wide) strings in the binary."""
    router = _get_router()
    code = '''
import idautils
results = []
for ea in idautils.Strings():
    s = idautils.StringItem(ea)
    if s and s.type == 2:  # Unicode
        results.append({
            "address": hex(ea),
            "value": str(s),
        })
result = results
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)
