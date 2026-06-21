"""
Expanded Search API — tools for searching bytes, text, immediates, regex, and binary patterns.
"""

from __future__ import annotations

from typing import Annotated, Any

from .framework import tool
from .router.router import ToolRouter
from .sync import idasync


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


@tool
@idasync
async def search_bytes(
    pattern: Annotated[str, "Byte pattern to search for (hex, e.g., '554889E5' or '55 48 89 E5')"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Search for byte sequences in the binary. Returns list of addresses."""
    pattern = pattern.replace(" ", "")
    router = _get_router()
    return await router.route_call("find_bytes", pattern, instance_id=instance_id or None)


@tool
@idasync
async def search_text(
    text: Annotated[str, "Text to search for"],
    case_sensitive: Annotated[bool, "Case-sensitive search"] = False,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Search for text strings in the binary's disassembly and data."""
    router = _get_router()
    return await router.route_call("find_text", text, case_sensitive, instance_id=instance_id or None)


@tool
@idasync
async def search_immediate_value(
    value: Annotated[int, "Immediate value to search for"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Search for immediate values in instructions."""
    router = _get_router()
    return await router.route_call("find_immediate", value, instance_id=instance_id or None)


@tool
@idasync
async def find_regex(
    pattern: Annotated[str, "Regex pattern to search for in strings"],
    limit: Annotated[int, "Max matches (default: 30, max: 500)"] = 30,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Search strings by case-insensitive regex pattern."""
    router = _get_router()
    results = await router.route_call("find_regex", pattern, instance_id=instance_id or None)
    return {"pattern": pattern, "matches": (results or [])[:limit], "count": len(results or [])}


@tool
@idasync
async def find_binary_sequence(
    pattern: Annotated[str, "Binary sequence to find (hex string)"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Find all occurrences of a binary sequence in the binary."""
    return await search_bytes(pattern, instance_id=instance_id)


@tool
@idasync
async def find_bytes_between(
    pattern: Annotated[str, "Byte pattern to search for (hex)"],
    start: Annotated[str, "Start address for search"],
    end: Annotated[str, "End address for search (exclusive)"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Search for byte pattern within a specific address range."""
    router = _get_router()
    pattern = pattern.replace(" ", "")
    code = f'''
import ida_bytes
import ida_idaapi

pattern = bytes.fromhex("{pattern}")
start_ea = {start}
end_ea = {end}
results = []
ea = start_ea
while ea < end_ea:
    ea = ida_bytes.find_bytes(pattern, ea)
    if ea == ida_idaapi.BADADDR or ea >= end_ea:
        break
    results.append(hex(ea))
    ea += 1
    if len(results) >= 100:
        break
result = results
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def find_text_between(
    text: Annotated[str, "Text to search for"],
    start: Annotated[str, "Start address"],
    end: Annotated[str, "End address (exclusive)"],
    case_sensitive: Annotated[bool, "Case-sensitive search"] = False,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Search for text within a specific address range."""
    router = _get_router()
    code = f'''
import ida_search
import ida_idaapi

start_ea = {start}
end_ea = {end}
results = []
ea = start_ea
while ea < end_ea:
    ea = ida_search.find_text(ea, 0, 0, "{text}", {0 if case_sensitive else 1})
    if ea == ida_idaapi.BADADDR or ea >= end_ea:
        break
    results.append(hex(ea))
    ea += 1
    if len(results) >= 100:
        break
result = results
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def find_immediate_between(
    value: Annotated[int, "Immediate value to search for"],
    start: Annotated[str, "Start address"],
    end: Annotated[str, "End address (exclusive)"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Search for immediate values within a specific address range."""
    router = _get_router()
    code = f'''
import ida_search
import ida_idaapi

start_ea = {start}
end_ea = {end}
results = []
ea = start_ea
while ea < end_ea:
    ea = ida_search.find_imm(ea, ida_search.SEARCH_UP | ida_search.SEARCH_DOWN, {value})
    if ea == ida_idaapi.BADADDR or ea >= end_ea:
        break
    results.append(hex(ea))
    ea += 1
    if len(results) >= 100:
        break
result = results
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)
