"""
Expanded Segments API — tools for querying and managing memory segments.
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
async def get_segments(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """List all memory segments with start/end addresses, names, sizes, and permissions."""
    router = _get_router()
    return await router.route_call("get_segments", instance_id=instance_id or None)


@tool
@idasync
async def get_segment_at(
    addr: Annotated[str, "Address to find segment for"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get the segment containing the given address."""
    router = _get_router()
    return await router.route_call("get_segment_at", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_segment_by_name(
    name: Annotated[str, "Segment name (e.g., '.text')"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get a segment by its name."""
    segments = await get_segments(instance_id=instance_id)
    for seg in segments:
        if seg.get("name") == name:
            return seg
    return None


@tool
@idasync
async def get_segment_count(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> int:
    """Get the total number of segments."""
    segments = await get_segments(instance_id=instance_id)
    return len(segments)


@tool
@idasync
async def get_segment_size(
    addr: Annotated[str, "Address or segment name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Get the size of a segment."""
    seg = await get_segment_at(addr, instance_id=instance_id)
    if not seg:
        seg = await get_segment_by_name(addr, instance_id=instance_id)
    if seg:
        return seg.get("size")
    return None


@tool
@idasync
async def get_segment_start(
    addr: Annotated[str, "Address or segment name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the start address of a segment."""
    seg = await get_segment_at(addr, instance_id=instance_id)
    if not seg:
        seg = await get_segment_by_name(addr, instance_id=instance_id)
    if seg:
        return seg.get("start_ea")
    return None


@tool
@idasync
async def get_segment_end(
    addr: Annotated[str, "Address or segment name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the end address of a segment."""
    seg = await get_segment_at(addr, instance_id=instance_id)
    if not seg:
        seg = await get_segment_by_name(addr, instance_id=instance_id)
    if seg:
        return seg.get("end_ea")
    return None


@tool
@idasync
async def get_segment_class(
    addr: Annotated[str, "Address or segment name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the class of a segment (CODE, DATA, etc.)."""
    seg = await get_segment_at(addr, instance_id=instance_id)
    if not seg:
        seg = await get_segment_by_name(addr, instance_id=instance_id)
    if seg:
        return seg.get("class")
    return None


@tool
@idasync
async def get_segment_bitness(
    addr: Annotated[str, "Address or segment name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Get the bitness of a segment (16, 32, or 64)."""
    seg = await get_segment_at(addr, instance_id=instance_id)
    if not seg:
        seg = await get_segment_by_name(addr, instance_id=instance_id)
    if seg:
        return seg.get("bitness")
    return None


@tool
@idasync
async def get_segment_permissions(
    addr: Annotated[str, "Address or segment name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get the permissions of a segment (read/write/execute)."""
    router = _get_router()
    code = f'''
import ida_segment
seg = ida_segment.getseg({addr})
if seg:
    result = {{
        "readable": bool(seg.perm & 4),
        "writable": bool(seg.perm & 2),
        "executable": bool(seg.perm & 1),
        "permissions": seg.perm,
    }}
else:
    result = None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_segment_comment(
    addr: Annotated[str, "Address or segment name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the comment on a segment."""
    router = _get_router()
    code = f'''
import ida_segment
seg = ida_segment.getseg({addr})
if seg:
    result = ida_segment.get_segm_comment(seg)
else:
    result = None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_code_segments(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all executable (code) segments."""
    segments = await get_segments(instance_id=instance_id)
    return [s for s in segments if s.get("class") == "CODE"]


@tool
@idasync
async def get_data_segments(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all data segments."""
    segments = await get_segments(instance_id=instance_id)
    return [s for s in segments if s.get("class") != "CODE"]
