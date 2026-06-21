"""
Entry Points API — tools for querying and managing entry points.
"""

from __future__ import annotations

from typing import Annotated, Any, Optional

from .framework import tool
from .router.router import ToolRouter
from .sync import idasync


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


@tool
@idasync
async def get_entry_points(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """List all entry points (main, TLS callbacks, etc.) with ordinals and addresses."""
    router = _get_router()
    return await router.route_call("get_entry_points", instance_id=instance_id or None)


@tool
@idasync
async def get_entry_point_count(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> int:
    """Get the number of entry points."""
    entries = await get_entry_points(instance_id=instance_id)
    return len(entries)


@tool
@idasync
async def get_entry_point_by_ordinal(
    ordinal: Annotated[int, "Entry point ordinal"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get an entry point by its ordinal."""
    entries = await get_entry_points(instance_id=instance_id)
    for entry in entries:
        if entry.get("ordinal") == ordinal:
            return entry
    return None


@tool
@idasync
async def get_entry_point_by_name(
    name: Annotated[str, "Entry point name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get an entry point by its name."""
    entries = await get_entry_points(instance_id=instance_id)
    for entry in entries:
        if entry.get("name") == name:
            return entry
    return None


@tool
@idasync
async def get_entry_point_at(
    addr: Annotated[str, "Address to find entry point at"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get the entry point at the given address."""
    entries = await get_entry_points(instance_id=instance_id)
    for entry in entries:
        if entry.get("address") == addr:
            return entry
    return None


@tool
@idasync
async def add_entry_point(
    addr: Annotated[str, "Address to add entry point at"],
    name: Annotated[str, "Entry point name"],
    ordinal: Annotated[int, "Entry point ordinal (0 = auto)"] = 0,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Add a new entry point."""
    router = _get_router()
    code = f'''
import ida_entry
ea = {addr}
ord = {ordinal} if {ordinal} > 0 else ida_entry.get_entry_qty() + 1
if ida_entry.add_entry(ord, ea, "{name}", True):
    result = {{"ok": True, "ordinal": ord, "addr": "{addr}", "name": "{name}"}}
else:
    result = {{"ok": False, "error": "Failed to add entry point"}}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def rename_entry_point(
    ordinal: Annotated[int, "Entry point ordinal to rename"],
    name: Annotated[str, "New name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Rename an entry point."""
    router = _get_router()
    code = f'''
import ida_entry
if ida_entry.rename_entry({ordinal}, "{name}"):
    result = {{"ok": True, "ordinal": {ordinal}, "name": "{name}"}}
else:
    result = {{"ok": False, "error": "Failed to rename entry point"}}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def set_entry_forwarder(
    ordinal: Annotated[int, "Entry point ordinal"],
    forwarder: Annotated[str, "Forwarder string (e.g., 'other_dll.function')"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Set a forwarder for an entry point."""
    router = _get_router()
    code = f'''
import ida_entry
if ida_entry.set_entry_forwarder({ordinal}, "{forwarder}"):
    result = {{"ok": True, "ordinal": {ordinal}, "forwarder": "{forwarder}"}}
else:
    result = {{"ok": False, "error": "Failed to set forwarder"}}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_entry_forwarders(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all entry points that have forwarders."""
    entries = await get_entry_points(instance_id=instance_id)
    return [e for e in entries if e.get("forwarder")]
