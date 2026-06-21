"""
Expanded Comments API — tools for setting, getting, and managing comments and bookmarks.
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
async def set_comment(
    addr: Annotated[str, "Address to set comment at"],
    comment: Annotated[str, "Comment text to set"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Set a regular comment at the given address."""
    router = _get_router()
    return await router.route_call("set_comment", addr, comment, instance_id=instance_id or None)


@tool
@idasync
async def get_comment(
    addr: Annotated[str, "Address to get comment from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the regular comment at the given address."""
    router = _get_router()
    return await router.route_call("get_comment", addr, instance_id=instance_id or None)


@tool
@idasync
async def delete_comment(
    addr: Annotated[str, "Address to delete comment from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Delete the comment at the given address."""
    router = _get_router()
    return await router.route_call("delete_comment", addr, instance_id=instance_id or None)


@tool
@idasync
async def set_repeatable_comment(
    addr: Annotated[str, "Address to set repeatable comment at"],
    comment: Annotated[str, "Repeatable comment text"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Set a repeatable comment at the given address."""
    router = _get_router()
    code = f'''
import ida_bytes
ea = {addr}
ida_bytes.set_cmt(ea, "{comment}", True)
result = {{"ok": True}}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_repeatable_comment(
    addr: Annotated[str, "Address to get repeatable comment from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the repeatable comment at the given address."""
    router = _get_router()
    code = f'''
import ida_bytes
ea = {addr}
result = ida_bytes.get_cmt(ea, True)
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def set_extra_comment(
    addr: Annotated[str, "Address to set extra comment at"],
    comment: Annotated[str, "Extra comment text"],
    anterior: Annotated[bool, "True for anterior (before), False for posterior (after)"] = True,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Set an extra comment (anterior/posterior) at the given address."""
    router = _get_router()
    kind = 0 if anterior else 1  # 0=anterior, 1=posterior
    code = f'''
import ida_lines
ea = {addr}
ida_lines.add_extra_cmt(ea, {kind}, "{comment}")
result = {{"ok": True}}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_extra_comments(
    addr: Annotated[str, "Address to get extra comments from"],
    anterior: Annotated[bool, "True for anterior, False for posterior"] = True,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[str]:
    """Get extra comments (anterior/posterior) at the given address."""
    router = _get_router()
    kind = 0 if anterior else 1
    code = f'''
import ida_lines
ea = {addr}
results = []
for i in range(ida_lines.get_extra_cmt_qty(ea, {kind})):
    cmt = ida_lines.get_extra_cmt(ea, {kind}, i)
    if cmt:
        results.append(cmt)
result = results
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_all_comments(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all comments in the binary."""
    router = _get_router()
    code = '''
import ida_bytes
import idautils
results = []
for ea in idautils.Heads():
    cmt = ida_bytes.get_cmt(ea, False)
    if cmt:
        results.append({
            "address": hex(ea),
            "comment": cmt,
            "type": "regular",
        })
    rpt = ida_bytes.get_cmt(ea, True)
    if rpt:
        results.append({
            "address": hex(ea),
            "comment": rpt,
            "type": "repeatable",
        })
result = results[:500]
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def add_bookmark(
    addr: Annotated[str, "Address to bookmark"],
    name: Annotated[str, "Bookmark label/name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Add a bookmark at the given address with a label."""
    router = _get_router()
    code = f'''
import idc
ea = {addr}
# Find a free bookmark slot (0-255)
for i in range(256):
    existing = idc.get_bookmark(i)
    if existing == idc.BADADDR or existing == 0xFFFFFFFF:
        idc.put_bookmark(ea, i, 0, 0, 0, "{name}")
        result = {{"ok": True, "addr": "{addr}", "name": "{name}", "slot": i}}
        break
else:
    result = {{"ok": False, "error": "All bookmark slots are full"}}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_bookmarks(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all bookmarks in the binary."""
    router = _get_router()
    code = '''
import idc
results = []
for i in range(256):
    ea = idc.get_bookmark(i)
    if ea != idc.BADADDR and ea != 0xFFFFFFFF and ea != 0:
        desc = idc.get_bookmark_desc(i) or ""
        results.append({
            "address": hex(ea),
            "name": desc,
            "slot": i,
        })
result = results
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def delete_bookmark(
    addr: Annotated[str, "Address to delete bookmark from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Delete a bookmark at the given address."""
    router = _get_router()
    code = f'''
import idc
ea = {addr}
for i in range(256):
    bm_ea = idc.get_bookmark(i)
    if bm_ea == ea:
        idc.put_bookmark(idc.BADADDR, i, 0, 0, 0, "")
        result = {{"ok": True, "slot": i}}
        break
else:
    result = {{"ok": False, "error": "Bookmark not found"}}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)
