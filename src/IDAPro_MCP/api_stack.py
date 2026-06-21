"""
Stack Frame API — tools for querying and managing stack variables.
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
async def stack_frame(
    addr: Annotated[str, "Function address to get stack frame for"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get stack variables for a function.

    Returns local variables and arguments with their names, types,
    and offsets in the stack frame.
    """
    router = _get_router()
    return await router.route_call("get_local_variables", addr, instance_id=instance_id or None)


@tool
@idasync
async def declare_stack(
    addr: Annotated[str, "Function address"],
    name: Annotated[str, "Stack variable name"],
    type_str: Annotated[str, "Type declaration (e.g., 'int', 'char *', 'MyStruct')"],
    offset: Annotated[int, "Stack offset (negative for locals, positive for args)"] = 0,
    is_argument: Annotated[bool, "Whether this is a function argument"] = False,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Declare a stack variable with a specific type.

    Creates or updates a stack variable at the given offset with
    the specified type and name.
    """
    router = _get_router()
    code = f"""
import ida_frame
import ida_typeinf
import ida_funcs

func = ida_funcs.get_func({addr})
if not func:
    raise ValueError("No function at {addr}")

frame = ida_frame.get_frame(func)
if not frame:
    raise ValueError("No frame for function")

# Create/update the stack variable
ti = ida_typeinf.tinfo_t()
if not ti.get_named_type(ida_typeinf.get_idtil(), "{type_str}"):
    # Try to parse as a simple type
    pass

# Set the member
ida_frame.set_member_name(frame, {offset}, "{name}")
ida_frame.set_member_type(frame, {offset}, ida_typeinf.synccode_t("{type_str}", 0))
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def delete_stack(
    addr: Annotated[str, "Function address"],
    name: Annotated[str, "Stack variable name to delete"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Delete a stack variable by name."""
    router = _get_router()
    code = f"""
import ida_frame
import ida_funcs

func = ida_funcs.get_func({addr})
if not func:
    raise ValueError("No function at {addr}")

frame = ida_frame.get_frame(func)
if not frame:
    raise ValueError("No frame for function")

# Find and delete the member
import ida_bytes
member = ida_frame.get_member_by_name(frame, "{name}")
if member:
    ida_bytes.del_struc_member(frame, member.soff)
    result = {{"ok": True, "name": "{name}"}}
else:
    result = {{"ok": False, "error": "Member not found"}}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)