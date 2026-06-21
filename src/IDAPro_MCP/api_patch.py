"""
Patch Management API — tools for managing patches and undo/redo operations.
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
async def revert_patch(
    addr: Annotated[str, "Address to revert patch at"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Revert a patch at the given address, restoring the original byte."""
    router = _get_router()
    code = f"""
import ida_bytes
ea = {addr}
if ida_bytes.is_mapped(ea):
    orig = ida_bytes.get_original_byte(ea)
    ida_bytes.patch_byte(ea, orig)
    result = {{"ok": True, "addr": "{addr}", "original_byte": hex(orig)}}
else:
    result = {{"ok": False, "error": "Address not mapped"}}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_original_bytes(
    addr: Annotated[str, "Address to get original bytes from"],
    size: Annotated[int, "Number of bytes to read"] = 16,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> str:
    """Get the original bytes (before patching) at an address."""
    router = _get_router()
    code = f"""
import ida_bytes
ea = {addr}
data = ida_bytes.get_original_bytes(ea, {size})
if data:
    result = data.hex()
else:
    result = ""
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def list_patches(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """List all patches in the database."""
    router = _get_router()
    code = """
import ida_bytes
import ida_segment
patches = []
# Iterate through all segments to find patches
for i in range(ida_segment.get_segm_qty()):
    seg = ida_segment.getnseg(i)
    if not seg:
        continue
    for ea in range(seg.start_ea, seg.end_ea):
        orig = ida_bytes.get_original_byte(ea)
        curr = ida_bytes.get_byte(ea)
        if orig != curr:
            patches.append({
                "addr": hex(ea),
                "original": hex(orig),
                "current": hex(curr),
            })
result = patches[:1000]  # Limit to 1000 patches
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def undo(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Undo the last operation in IDA's undo history."""
    router = _get_router()
    code = """
import ida_undo
if ida_undo.undo():
    result = {"ok": True}
else:
    result = {"ok": False, "error": "Nothing to undo"}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def redo(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Redo the last undone operation."""
    router = _get_router()
    code = """
import ida_undo
if ida_undo.redo():
    result = {"ok": True}
else:
    result = {"ok": False, "error": "Nothing to redo"}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)