"""
Import/Export API — tools for listing imports, exports, and entry points.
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
async def imports(
    offset: Annotated[int, "Starting offset (default: 0)"] = 0,
    count: Annotated[int, "Number of imports to return (default: 100, 0 = all)"] = 100,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """List imports with module names using offset/count pagination."""
    # Ensure int types (MCP protocol may pass strings)
    offset = int(offset)
    count = int(count)
    router = _get_router()
    all_imports = await router.route_call("get_imports", instance_id=instance_id or None)
    if not all_imports:
        return []
    if count > 0:
        return all_imports[offset:offset + count]
    return all_imports[offset:]


@tool
@idasync
async def exports(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """List all exported functions/symbols from the binary."""
    router = _get_router()
    return await router.route_call("get_entry_points", instance_id=instance_id or None)


@tool
@idasync
async def get_entry_points(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """List entry points (main, TLS callbacks, etc.) with ordinals and addresses."""
    router = _get_router()
    return await router.route_call("get_entry_points", instance_id=instance_id or None)
