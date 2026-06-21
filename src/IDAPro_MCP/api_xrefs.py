"""
Expanded Xrefs API — tools for querying cross-references, callers, callees, and data flow.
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
async def get_xrefs(
    addr: Annotated[str, "Address to get xrefs for"],
    direction: Annotated[str, "'to' (xrefs to this addr) or 'from' (xrefs from this addr)"] = "to",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get cross-references to or from an address."""
    router = _get_router()
    if direction == "to":
        return await router.route_call("get_xrefs_to", addr, instance_id=instance_id or None)
    else:
        return await router.route_call("get_xrefs_from", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_xrefs_to(
    addr: Annotated[str, "Address to find xrefs to"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all cross-references TO an address (what references this address)."""
    return await get_xrefs(addr, direction="to", instance_id=instance_id)


@tool
@idasync
async def get_xrefs_from(
    addr: Annotated[str, "Address to find xrefs from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all cross-references FROM an address (what this address references)."""
    return await get_xrefs(addr, direction="from", instance_id=instance_id)


@tool
@idasync
async def get_callers(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get functions that call the specified function."""
    router = _get_router()
    return await router.route_call("get_callers", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_callees(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get functions called by the specified function."""
    router = _get_router()
    return await router.route_call("get_callees", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_code_refs_to(
    addr: Annotated[str, "Address to find code references to"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Get all code references (calls/jumps) to an address."""
    xrefs = await get_xrefs(addr, direction="to", instance_id=instance_id)
    return [x["from_ea"] for x in xrefs]


@tool
@idasync
async def get_code_refs_from(
    addr: Annotated[str, "Address to find code references from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Get all code references (calls/jumps) from an address."""
    xrefs = await get_xrefs(addr, direction="from", instance_id=instance_id)
    return [x["to_ea"] for x in xrefs]


@tool
@idasync
async def get_data_refs_to(
    addr: Annotated[str, "Address to find data references to"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Get all data references to an address."""
    xrefs = await get_xrefs(addr, direction="to", instance_id=instance_id)
    return [x["from_ea"] for x in xrefs if "data" in x.get("type", "").lower()]


@tool
@idasync
async def get_data_refs_from(
    addr: Annotated[str, "Address to find data references from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Get all data references from an address."""
    xrefs = await get_xrefs(addr, direction="from", instance_id=instance_id)
    return [x["to_ea"] for x in xrefs if "data" in x.get("type", "").lower()]


@tool
@idasync
async def get_calls_to(
    addr: Annotated[str, "Address to find calls to"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Get all call instructions that target the given address."""
    xrefs = await get_xrefs(addr, direction="to", instance_id=instance_id)
    return [x["from_ea"] for x in xrefs if "call" in x.get("type", "").lower()]


@tool
@idasync
async def get_calls_from(
    addr: Annotated[str, "Address to find calls from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Get all call instructions from the given address."""
    xrefs = await get_xrefs(addr, direction="from", instance_id=instance_id)
    return [x["to_ea"] for x in xrefs if "call" in x.get("type", "").lower()]


@tool
@idasync
async def get_jumps_to(
    addr: Annotated[str, "Address to find jumps to"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Get all jump instructions that target the given address."""
    xrefs = await get_xrefs(addr, direction="to", instance_id=instance_id)
    return [x["from_ea"] for x in xrefs if "jump" in x.get("type", "").lower()]


@tool
@idasync
async def get_reads_of(
    addr: Annotated[str, "Address to find reads of"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Get all instructions that read from the given address."""
    xrefs = await get_xrefs(addr, direction="to", instance_id=instance_id)
    return [x["from_ea"] for x in xrefs if "read" in x.get("type", "").lower()]


@tool
@idasync
async def get_writes_to(
    addr: Annotated[str, "Address to find writes to"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Get all instructions that write to the given address."""
    xrefs = await get_xrefs(addr, direction="to", instance_id=instance_id)
    return [x["from_ea"] for x in xrefs if "write" in x.get("type", "").lower()]


@tool
@idasync
async def get_xref_count(
    addr: Annotated[str, "Address to count xrefs for"],
    direction: Annotated[str, "'to' or 'from'"] = "to",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> int:
    """Get the number of cross-references to or from an address."""
    xrefs = await get_xrefs(addr, direction=direction, instance_id=instance_id)
    return len(xrefs)


@tool
@idasync
async def get_caller_count(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> int:
    """Get the number of functions that call the specified function."""
    callers = await get_callers(addr, instance_id=instance_id)
    return len(callers)


@tool
@idasync
async def get_callee_count(
    addr: Annotated[str, "Function address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> int:
    """Get the number of functions called by the specified function."""
    callees = await get_callees(addr, instance_id=instance_id)
    return len(callees)
