"""
Expanded Names API — tools for querying and managing names/symbols.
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
async def get_name(
    addr: Annotated[str, "Address to get name at"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the name/symbol at the given address."""
    router = _get_router()
    return await router.route_call("get_name", addr, instance_id=instance_id or None)


@tool
@idasync
async def set_name(
    addr: Annotated[str, "Address to set name at"],
    name: Annotated[str, "Name to set"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Set a name at the given address."""
    router = _get_router()
    return await router.route_call("set_name", addr, name, instance_id=instance_id or None)


@tool
@idasync
async def delete_name(
    addr: Annotated[str, "Address to delete name from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Delete a name at the given address."""
    router = _get_router()
    return await router.route_call("delete_name", addr, instance_id=instance_id or None)


@tool
@idasync
async def force_name(
    addr: Annotated[str, "Address to force name at"],
    name: Annotated[str, "Name to force (tries variations if exists)"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Force set a name at the given address, trying variations if the name exists."""
    router = _get_router()
    code = f'''
import ida_name
ea = {addr}
if ida_name.force_name(ea, "{name}"):
    result = {{"ok": True, "addr": "{addr}", "name": "{name}"}}
else:
    result = {{"ok": False, "error": "Failed to force name"}}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_demangled_name(
    addr: Annotated[str, "Address to get demangled name at"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the demangled name at the given address."""
    router = _get_router()
    code = f'''
import ida_name
ea = {addr}
result = ida_name.get_demangled_name(ea, 0, 0, 0, 0)
if not result:
    result = ida_name.get_name(ea)
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def demangle_name(
    name: Annotated[str, "Mangled name to demangle"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Demangle a C++ name string."""
    router = _get_router()
    code = f'''
import ida_name
result = ida_name.demangle_name("{name}", 0)
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
def validate_name(
    name: Annotated[str, "Name to validate"],
) -> bool:
    """Check if a string is a valid IDA identifier name."""
    if not name:
        return False
    if not name[0].isalpha() and name[0] != "_":
        return False
    return all(c.isalnum() or c == "_" for c in name)


@tool
@idasync
async def is_name_public(
    addr: Annotated[str, "Address to check"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if the name at the given address is public (global)."""
    router = _get_router()
    code = f'''
import ida_name
ea = {addr}
result = ida_name.is_public_name(ea)
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def is_name_weak(
    addr: Annotated[str, "Address to check"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if the name at the given address is weak."""
    router = _get_router()
    code = f'''
import ida_name
ea = {addr}
result = ida_name.is_weak_name(ea)
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def make_name_public(
    addr: Annotated[str, "Address to make public"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Make the name at the given address public (global)."""
    router = _get_router()
    code = f'''
import ida_name
ea = {addr}
if ida_name.set_public_name(ea, True):
    result = {{"ok": True}}
else:
    result = {{"ok": False, "error": "Failed to make public"}}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def make_name_non_public(
    addr: Annotated[str, "Address to make non-public"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Make the name at the given address non-public (local)."""
    router = _get_router()
    code = f'''
import ida_name
ea = {addr}
if ida_name.set_public_name(ea, False):
    result = {{"ok": True}}
else:
    result = {{"ok": False, "error": "Failed to make non-public"}}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_all_names(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all named locations in the binary."""
    router = _get_router()
    code = '''
import idautils
import ida_name
results = []
for ea, name in idautils.Names():
    results.append({
        "address": hex(ea),
        "name": name,
    })
result = results[:1000]
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)
