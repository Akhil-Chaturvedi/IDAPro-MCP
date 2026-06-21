"""
Control Flow API — tools for call graphs, data flow, and function relationships.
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
async def get_call_graph(
    addr: Annotated[str, "Function address to get call graph for (empty = full binary)"],
    depth: Annotated[int, "Maximum call depth (default: 3)"] = 3,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get the call graph for a function or the entire binary.

    Returns a graph of function calls with nodes and edges.
    """
    router = _get_router()
    depth = int(depth)
    visited = set()
    nodes = []
    edges = []
    to_process = [(addr, 0)] if addr else []

    if not addr:
        # Get all functions
        funcs = await router.route_call("list_functions", 0, 10000, instance_id=instance_id or None)
        for func in funcs:
            ea = func.get("start_ea", "")
            if ea:
                to_process.append((ea, 0))

    while to_process:
        current_addr, current_depth = to_process.pop(0)
        if current_addr in visited or current_depth > depth:
            continue
        visited.add(current_addr)

        # Get function info
        func_info = await router.route_call("get_function", current_addr, instance_id=instance_id or None)
        if func_info:
            nodes.append({
                "addr": current_addr,
                "name": func_info.get("name", ""),
                "depth": current_depth,
            })

        # Get callees
        callees = await router.route_call("get_callees", current_addr, instance_id=instance_id or None)
        for callee in callees:
            callee_ea = callee.get("ea", "")
            if callee_ea:
                edges.append({
                    "from": current_addr,
                    "to": callee_ea,
                    "type": "call",
                })
                if callee_ea not in visited:
                    to_process.append((callee_ea, current_depth + 1))

    return {
        "root": addr,
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
    }


@tool
@idasync
async def get_data_flow(
    addr: Annotated[str, "Address to trace data flow from"],
    direction: Annotated[str, "'forward' or 'backward'"] = "forward",
    max_depth: Annotated[int, "Maximum traversal depth"] = 3,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Trace data flow through cross-references.

    Follows data references forward (from) or backward (to) the given address.
    """
    return await trace_data_flow(addr, direction, max_depth, instance_id=instance_id)


@tool
@idasync
async def get_control_flow(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get the control flow graph for a function (basic blocks and transitions)."""
    return await get_flowchart(addr, instance_id=instance_id)


@tool
@idasync
async def get_function_complexity(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Calculate cyclomatic complexity and other metrics for a function."""
    router = _get_router()
    code = f'''
import ida_funcs
import ida_gdl
import idautils

func = ida_funcs.get_func({addr})
if not func:
    result = {{"error": "Function not found"}}
else:
    flow = ida_gdl.qflow_chart_t()
    flow.create("flowchart", func, func.start_ea, func.end_ea, 0)
    nodes = flow.size()
    edges = 0
    for i in range(nodes):
        edges += flow.nsucc(i)
    insn_count = len(list(idautils.FuncItems(func.start_ea)))
    result = {{
        "addr": "{addr}",
        "name": ida_funcs.get_func_name(func.start_ea),
        "basic_blocks": nodes,
        "edges": edges,
        "cyclomatic_complexity": edges - nodes + 2,
        "instruction_count": insn_count,
        "size": func.end_ea - func.start_ea,
    }}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def find_critical_paths(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Find critical execution paths in a function (longest paths in CFG)."""
    router = _get_router()
    code = f'''
import ida_funcs
import ida_gdl

func = ida_funcs.get_func({addr})
if not func:
    result = []
else:
    flow = ida_gdl.qflow_chart_t()
    flow.create("flowchart", func, func.start_ea, func.end_ea, 0)
    paths = []
    for i in range(flow.size()):
        block = flow[i]
        paths.append({{
            "block_index": i,
            "start_ea": hex(block.start_ea),
            "end_ea": hex(block.end_ea),
            "type": str(block.type) if hasattr(block, 'type') else "unknown",
        }})
    result = paths
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)
