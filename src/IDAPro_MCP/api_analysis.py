"""
Analysis API — tools for binary survey, function analysis, and data flow tracing.
"""

from __future__ import annotations

from typing import Annotated, Any

from .framework import tool, tool_timeout
from .router.router import ToolRouter
from .sync import idasync


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


@tool
@idasync
@tool_timeout(120.0)
async def analyze_function(
    addr: Annotated[str, "Function address or name"],
    include_asm: Annotated[bool, "Include full disassembly (default: false, saves tokens)"] = False,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Compact single-function analysis: pseudocode, strings, constants, callers, callees, xrefs, blocks.

    Returns a comprehensive analysis of the function including its decompiled
    pseudocode, referenced strings, constants, callers, callees, and cross-references.
    """
    router = _get_router()
    return await router.route_call("analyze_function", addr, instance_id=instance_id or None)


@tool
@idasync
@tool_timeout(180.0)
async def analyze_component(
    addrs: Annotated[list[str] | str, "Function addresses (comma-separated or list)"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Analyze related functions as a group: per-function summaries, internal call graph, shared data.

    Useful for understanding how a group of related functions interact.
    """
    from .utils import normalize_list_input
    addrs = normalize_list_input(addrs)
    router = _get_router()
    results = []
    for addr in addrs:
        result = await router.route_call("analyze_function", addr, instance_id=instance_id or None)
        results.append(result)
    return {
        "functions": results,
        "count": len(results),
    }


@tool
@idasync
@tool_timeout(120.0)
async def survey_binary(
    detail_level: Annotated[str, "Detail level: 'standard' or 'minimal'"] = "standard",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get a compact overview of the binary in one call.

    Returns file metadata, segment layout, entry points, statistics,
    top strings and functions, imports, and call graph summary.
    Use this as your FIRST tool when analyzing a new binary.
    """
    router = _get_router()
    return await router.route_call("survey_binary", instance_id=instance_id or None)


@tool
@idasync
@tool_timeout(120.0)
async def trace_data_flow(
    addr: Annotated[str, "Starting address"],
    direction: Annotated[str, "'forward' (xrefs from) or 'backward' (xrefs to)"] = "forward",
    max_depth: Annotated[int, "Maximum traversal depth"] = 5,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Trace data flow forward or backward through cross-references.

    Useful for understanding how data moves through the binary.
    """
    router = _get_router()
    visited = set()
    results = []
    current_addrs = [addr]

    for depth in range(max_depth):
        if not current_addrs:
            break
        next_addrs = []
        for current_addr in current_addrs:
            if current_addr in visited:
                continue
            visited.add(current_addr)

            if direction == "forward":
                xrefs = await router.route_call(
                    "get_xrefs_from", current_addr, instance_id=instance_id or None
                )
            else:
                xrefs = await router.route_call(
                    "get_xrefs_to", current_addr, instance_id=instance_id or None
                )

            for xref in xrefs:
                target = xref.get("to_ea" if direction == "forward" else "from_ea", "")
                if target and target not in visited:
                    results.append({
                        "depth": depth,
                        "from": current_addr,
                        "to": target,
                        "type": xref.get("type", ""),
                    })
                    next_addrs.append(target)

        current_addrs = next_addrs

    return {
        "start_addr": addr,
        "direction": direction,
        "max_depth": max_depth,
        "results": results,
        "total_refs": len(results),
    }
