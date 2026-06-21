"""
Heads API — tools for querying heads (defined items) in the binary.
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
async def get_heads(
    start: Annotated[str, "Start address (hex, optional)"] = "",
    end: Annotated[str, "End address (hex, optional)"] = "",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """List all heads (defined items) in the binary, optionally in an address range.

    Returns whether each head is code, data, or unknown.
    """
    router = _get_router()
    return await router.route_call("get_heads", start, end, instance_id=instance_id or None)


@tool
@idasync
async def is_code(
    addr: Annotated[str, "Address to check"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if the item at the given address is code."""
    heads = await get_heads(addr, instance_id=instance_id)
    for h in heads:
        if h.get("ea") == addr:
            return h.get("is_code", False)
    return False


@tool
@idasync
async def is_data(
    addr: Annotated[str, "Address to check"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if the item at the given address is data."""
    heads = await get_heads(addr, instance_id=instance_id)
    for h in heads:
        if h.get("ea") == addr:
            return h.get("is_data", False)
    return False