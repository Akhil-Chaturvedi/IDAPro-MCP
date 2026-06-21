"""
Hex-Rays Decompilation API — tools for disassembly, pseudocode, microcode, and control flow.
"""

from __future__ import annotations

from typing import Annotated, Any, Optional

from .framework import tool, tool_timeout
from .router.router import ToolRouter
from .sync import idasync


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


@tool
@idasync
async def get_disassembly(
    addr: Annotated[str, "Function address or starting address"],
    lines: Annotated[int, "Maximum number of lines to return (default: 50)"] = 50,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Get disassembly for a function or address range.

    Returns the assembly instructions as a list of strings.
    If addr is a function, returns that function's disassembly.
    Otherwise returns instructions starting from addr.
    """
    router = _get_router()
    return await router.route_call("get_disassembly", addr, lines, instance_id=instance_id or None)


@tool
@idasync
@tool_timeout(90.0)
async def decompile_function(
    addr: Annotated[str, "Function address or name to decompile"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Decompile a function to pseudocode using the Hex-Rays decompiler.

    Returns the decompiled C-like pseudocode as a list of lines.
    Requires Hex-Rays decompiler to be available.
    """
    router = _get_router()
    return await router.route_call("get_pseudocode", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_microcode(
    addr: Annotated[str, "Function address to get microcode for"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Get microcode for a function (Hex-Rays internal representation).

    Returns the microcode as a list of lines. Requires Hex-Rays decompiler.
    """
    router = _get_router()
    return await router.route_call("get_microcode", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_flowchart(
    addr: Annotated[str, "Function address to get flowchart for"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get the control flow graph for a function.

    Returns basic blocks with their start/end addresses and types.
    Useful for understanding function structure and complexity.
    """
    router = _get_router()
    return await router.route_call("get_flowchart", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_basic_blocks(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get basic blocks for a function from its control flow graph.

    Returns each block's start/end addresses and type.
    """
    fc = await get_flowchart(addr, instance_id=instance_id)
    if fc and "blocks" in fc:
        return fc["blocks"]
    return []


@tool
@idasync
async def force_recompile(
    addr: Annotated[str, "Function address to force recompile (optional, empty = all)"] = "",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Force recompile function(s) in the decompiler.

    Useful after patching or modifying function types to get
    updated pseudocode.
    """
    if not addr:
        # Recompile all functions
        router = _get_router()
        funcs = await router.route_call("list_functions", 0, 10000, instance_id=instance_id or None)
        count = 0
        for func in funcs:
            try:
                await router.route_call(
                    "get_pseudocode", func["start_ea"], instance_id=instance_id or None
                )
                count += 1
            except Exception:
                pass
        return {"ok": True, "recompiled_count": count}

    # Recompile single function
    router = _get_router()
    try:
        result = await router.route_call("get_pseudocode", addr, instance_id=instance_id or None)
        return {"ok": True, "addr": addr, "lines": len(result) if result else 0}
    except Exception as e:
        return {"ok": False, "addr": addr, "error": str(e)}