"""
Types API — tools for declaring, inspecting, and applying types in IDA Pro.
"""

from __future__ import annotations

from typing import Annotated, Any, Optional

from .framework import tool
from .router.router import ToolRouter
from .sync import idasync
from .utils import normalize_list_input


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


@tool
@idasync
async def type_query(
    filter: Annotated[str, "Optional type name filter (substring match)"] = "",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Query the type catalog for all registered types.

    Returns type names, sizes, and kinds. Optionally filter by name.
    """
    router = _get_router()
    all_types = await router.route_call("get_types", instance_id=instance_id or None)
    if not all_types:
        return []
    if filter:
        filter_lower = filter.lower()
        return [t for t in all_types if filter_lower in t.get("name", "").lower()]
    return all_types


@tool
@idasync
async def type_inspect(
    name: Annotated[str, "Type name to inspect"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Inspect a named type (size, kind, declaration, members).

    Returns detailed information about a type including its
    size, kind, and declaration string.
    """
    router = _get_router()
    return await router.route_call("get_type_by_name", name, instance_id=instance_id or None)


@tool
@idasync
async def get_type_at(
    addr: Annotated[str, "Address to get type at"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get the type applied at a given address."""
    router = _get_router()
    # Get function first to check signature
    func = await router.route_call("get_function", addr, instance_id=instance_id or None)
    if func:
        sig = await router.route_call("get_function_signature", addr, instance_id=instance_id or None)
        if sig:
            return {"addr": addr, "type": sig}
    return {"addr": addr, "type": None}


@tool
@idasync
async def get_type_by_name(
    name: Annotated[str, "Type name to look up"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get type information by name."""
    router = _get_router()
    return await router.route_call("get_type_by_name", name, instance_id=instance_id or None)


@tool
@idasync
async def declare_type(
    decls: Annotated[list[str] | str, "C type declaration(s) to add to the local type library"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Declare C type definitions in the local type library.

    Accepts one or more C type declarations (struct, typedef, enum, etc.)
    and parses them into IDA's type system.
    """
    decls = normalize_list_input(decls)
    router = _get_router()
    results = []
    for decl in decls:
        try:
            result = await router.route_call("declare_type", decl, instance_id=instance_id or None)
            results.append({"declaration": decl, "ok": True, "result": result})
        except Exception as e:
            results.append({"declaration": decl, "ok": False, "error": str(e)})
    return results


@tool
@idasync
async def set_type(
    addr: Annotated[str, "Address to apply type at"],
    type_name: Annotated[str, "Type name to apply"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Apply a type (function signature, struct, etc.) at a given address.

    Looks up the type by name and applies it to the address.
    """
    router = _get_router()
    return await router.route_call("apply_type", addr, type_name, instance_id=instance_id or None)


@tool
@idasync
async def infer_types(
    addr: Annotated[str, "Address to infer type at"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Infer and apply likely types at a target address.

    Uses IDA's type inference heuristics to determine the
    appropriate type for the given address.
    """
    router = _get_router()
    func = await router.route_call("get_function", addr, instance_id=instance_id or None)
    if func:
        sig = await router.route_call("get_function_signature", addr, instance_id=instance_id or None)
        return {"addr": addr, "name": func.get("name"), "inferred_type": sig}
    return {"addr": addr, "error": "No function at address"}


@tool
@idasync
async def read_struct(
    addr: Annotated[str, "Address to read struct from"],
    type_name: Annotated[str, "Struct type name to read"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Read struct fields from memory at address.

    Interprets memory at the given address as the specified struct type
    and returns field values.
    """
    router = _get_router()
    return await router.route_call("read_struct", addr, type_name, instance_id=instance_id or None)


@tool
@idasync
async def search_structs(
    filter: Annotated[str, "Case-insensitive substring to search for in structure names"] = "",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Search local structs/unions by name pattern.

    Returns matching struct type names and basic info.
    """
    return await type_query(filter=filter, instance_id=instance_id)


@tool
@idasync
async def enum_upsert(
    enum_name: Annotated[str, "Enum type name to create or update"],
    members: Annotated[list[dict] | str, "Enum members as list of {name, value} dicts or JSON string"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Create or update an enum type with the given members.

    If the enum doesn't exist, it's created. If it does, members are upserted.
    """
    import json
    if isinstance(members, str):
        members = json.loads(members)
    router = _get_router()
    # Declare enum via C declaration
    members_str = ", ".join(f"{m['name']} = {m['value']}" for m in members)
    decl = f"enum {enum_name} {{ {members_str} }};"
    return await router.route_call("declare_type", decl, instance_id=instance_id or None)