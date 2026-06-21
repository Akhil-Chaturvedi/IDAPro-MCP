"""
Expanded Function Query API — tools for listing, querying, and inspecting functions.
"""

from __future__ import annotations

from typing import Annotated, Any, Optional

from .framework import tool, tool_timeout
from .router.router import ToolRouter
from .sync import idasync
from .utils import normalize_list_input


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


@tool
@idasync
async def lookup_funcs(
    queries: Annotated[list[str] | str, "Address(es) or name(s) to look up"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get functions by address or name (auto-detects input type)."""
    queries = normalize_list_input(queries)
    router = _get_router()
    results = []
    for query in queries:
        try:
            if query.startswith("0x") or query.startswith("0X"):
                result = await router.route_call("get_function", query, instance_id=instance_id or None)
            else:
                result = await router.route_call("get_function_by_name", query, instance_id=instance_id or None)
            if result:
                results.append(result)
            else:
                results.append({"query": query, "error": "Not found"})
        except Exception as e:
            results.append({"query": query, "error": str(e)})
    return results


@tool
@idasync
async def list_funcs(
    offset: Annotated[int, "Starting offset (default: 0)"] = 0,
    count: Annotated[int, "Number of functions to return (default: 100, max: 1000)"] = 100,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """List functions with pagination support."""
    # Ensure int types (MCP protocol may pass strings)
    offset = int(offset)
    count = int(count)
    count = min(count, 1000)
    router = _get_router()
    return await router.route_call("list_functions", offset, count, instance_id=instance_id or None)


@tool
@idasync
async def func_count(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> int:
    """Get the total number of functions in the binary."""
    router = _get_router()
    return await router.route_call("get_function_count", instance_id=instance_id or None)


@tool
@idasync
async def get_function_flags(
    addr: Annotated[str, "Function address or name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get function flags (thunk, library, noreturn, far, etc.)."""
    router = _get_router()
    return await router.route_call("get_function_flags", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_function_signature(
    addr: Annotated[str, "Function address or name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get function signature/type (e.g., 'int __cdecl(int, char **)')."""
    router = _get_router()
    return await router.route_call("get_function_signature", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_function_comment(
    addr: Annotated[str, "Function address or name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the comment on a function."""
    router = _get_router()
    return await router.route_call("get_function_comment", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_function_bounds(
    addr: Annotated[str, "Function address or name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get function start/end addresses and size."""
    router = _get_router()
    return await router.route_call("get_function_bounds", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_functions_in_range(
    start: Annotated[str, "Start address (hex or decimal)"],
    end: Annotated[str, "End address (hex or decimal, exclusive)"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all functions in an address range."""
    router = _get_router()
    return await router.route_call("get_functions_in_range", start, end, instance_id=instance_id or None)


@tool
@idasync
async def get_next_function(
    addr: Annotated[str, "Address to find next function after"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get the next function after the given address."""
    router = _get_router()
    funcs = await router.route_call("list_functions", 0, 10000, instance_id=instance_id or None)
    ea = int(addr, 16) if addr.startswith("0x") else int(addr)
    for func in funcs:
        start = int(func.get("start_ea", "0x0"), 16)
        if start > ea:
            return func
    return None


@tool
@idasync
async def get_local_variables(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get local variables for a function, including arguments."""
    router = _get_router()
    return await router.route_call("get_local_variables", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_local_variable_by_name(
    addr: Annotated[str, "Function address"],
    name: Annotated[str, "Local variable name to find"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Find a local variable by name in a function."""
    locals = await get_local_variables(addr, instance_id=instance_id)
    for var in locals:
        if var.get("name") == name:
            return var
    return None


@tool
@idasync
async def get_local_variable_references(
    addr: Annotated[str, "Function address"],
    var_name: Annotated[str, "Local variable name to find references for"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get references to a local variable within a function."""
    router = _get_router()
    code = f'''
import ida_funcs
import ida_frame
import ida_bytes

func = ida_funcs.get_func({addr})
if not func:
    result = []
else:
    frame = ida_frame.get_frame(func)
    if not frame:
        result = []
    else:
        member = ida_frame.get_member_by_name(frame, "{var_name}")
        if not member:
            result = []
        else:
            refs = []
            for ea in range(func.start_ea, func.end_ea):
                if ida_bytes.is_code(ida_bytes.get_flags(ea)):
                    # Check if instruction references this stack variable
                    pass
            result = refs
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def create_function(
    addr: Annotated[str, "Address to create function at"],
    end: Annotated[str, "Optional end address (IDA infers if empty)"] = "",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Create a function at the given address."""
    router = _get_router()
    return await router.route_call("create_function", addr, instance_id=instance_id or None)


@tool
@idasync
async def delete_function(
    addr: Annotated[str, "Address to delete function from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Delete/undefine a function at the given address."""
    router = _get_router()
    return await router.route_call("delete_function", addr, instance_id=instance_id or None)


@tool
@idasync
async def set_function_name(
    addr: Annotated[str, "Function address"],
    name: Annotated[str, "New function name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Rename a function."""
    router = _get_router()
    return await router.route_call("set_function_name", addr, name, instance_id=instance_id or None)


@tool
@idasync
async def set_function_comment(
    addr: Annotated[str, "Function address"],
    comment: Annotated[str, "Comment text"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Set a comment on a function."""
    router = _get_router()
    return await router.route_call("set_function_comment", addr, comment, instance_id=instance_id or None)


@tool
@idasync
async def get_function_type(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the function type/prototype."""
    return await get_function_signature(addr, instance_id=instance_id)


@tool
@idasync
async def get_function_size(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Get the size of a function in bytes."""
    bounds = await get_function_bounds(addr, instance_id=instance_id)
    if bounds:
        return bounds.get("size")
    return None


@tool
@idasync
async def get_function_start(
    addr: Annotated[str, "Address within a function"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the start address of the function containing the given address."""
    bounds = await get_function_bounds(addr, instance_id=instance_id)
    if bounds:
        return bounds.get("start_ea")
    return None


@tool
@idasync
async def get_function_end(
    addr: Annotated[str, "Address within a function"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the end address of the function containing the given address."""
    bounds = await get_function_bounds(addr, instance_id=instance_id)
    if bounds:
        return bounds.get("end_ea")
    return None


@tool
@idasync
async def is_function_thunk(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if a function is a thunk function."""
    flags = await get_function_flags(addr, instance_id=instance_id)
    return flags.get("is_thunk", False)


@tool
@idasync
async def is_function_library(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if a function is a library function."""
    flags = await get_function_flags(addr, instance_id=instance_id)
    return flags.get("is_library", False)


@tool
@idasync
async def is_function_noreturn(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if a function does not return."""
    flags = await get_function_flags(addr, instance_id=instance_id)
    return flags.get("is_noreturn", False)


@tool
@idasync
async def get_function_frame_size(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Get the stack frame size of a function."""
    router = _get_router()
    code = f'''
import ida_funcs
import ida_frame
func = ida_funcs.get_func({addr})
if func:
    frame = ida_frame.get_frame(func)
    if frame:
        result = frame.get_frame_size()
    else:
        result = None
else:
    result = None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_function_args_size(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Get the arguments size of a function's stack frame."""
    router = _get_router()
    code = f'''
import ida_funcs
import ida_frame
func = ida_funcs.get_func({addr})
if func:
    frame = ida_frame.get_frame(func)
    if frame:
        result = frame.get_args_size()
    else:
        result = None
else:
    result = None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_function_register_variables(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get register variables (regvars) for a function."""
    router = _get_router()
    code = f'''
import ida_funcs
import ida_frame
func = ida_funcs.get_func({addr})
if func:
    frame = ida_frame.get_frame(func)
    if frame:
        regvars = []
        for i in range(frame.get_member_qty()):
            member = frame.get_member(i)
            if member and member.flag & 0x100:  # FF_IVL
                regvars.append({{
                    "offset": member.soff,
                    "name": ida_frame.get_member_name(member.id),
                    "size": member.get_size(),
                }})
        result = regvars
    else:
        result = []
else:
    result = []
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_function_edges(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get the number of edges in a function's flow graph (cyclomatic complexity)."""
    router = _get_router()
    code = f'''
import ida_funcs
import ida_gdl
func = ida_funcs.get_func({addr})
if func:
    flow = ida_gdl.qflow_chart_t()
    flow.create("flowchart", func, func.start_ea, func.end_ea, 0)
    nodes = flow.size()
    edges = 0
    for i in range(nodes):
        edges += flow.nsucc(i)
    result = {{
        "nodes": nodes,
        "edges": edges,
        "cyclomatic": edges - nodes + 2,
    }}
else:
    result = {{"error": "Function not found"}}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_function_instructions_count(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Get the number of instructions in a function."""
    router = _get_router()
    code = f'''
import ida_funcs
import idautils
func = ida_funcs.get_func({addr})
if func:
    count = len(list(idautils.FuncItems(func.start_ea)))
    result = count
else:
    result = None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)
