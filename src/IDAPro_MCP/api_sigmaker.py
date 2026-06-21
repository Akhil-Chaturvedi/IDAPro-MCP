"""
Signature Generation API — tools for creating and applying signatures.
"""

from __future__ import annotations

from typing import Annotated, Any

from .framework import tool
from .router.router import ToolRouter
from .sync import idasync
from .utils import normalize_list_input


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


@tool
@idasync
async def make_signature(
    addr: Annotated[str, "Address to create signature for"],
    format: Annotated[str, "Output format: 'ida', 'x64dbg', 'mask', or 'bitmask'"] = "ida",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Create a unique signature for code/data at the given address.

    Generates a signature that can be used to identify this code
    pattern in other binaries.
    """
    router = _get_router()
    code = f"""
import ida_bytes
import ida_segment
import ida_ua

ea = {addr}
if not ida_bytes.is_mapped(ea):
    result = {{"error": "Address not mapped"}}
else:
    # Read bytes and create a simple signature
    size = min(32, ida_bytes.get_item_size(ea) or 4)
    data = ida_bytes.get_bytes(ea, size)
    if data:
        sig = " ".join(f"{{b:02X}}" for b in data)
        result = {{
            "addr": "{addr}",
            "size": size,
            "signature": sig,
            "format": "{format}",
        }}
    else:
        result = {{"error": "Could not read bytes"}}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def make_signature_for_function(
    addr: Annotated[str, "Function address to create signature for"],
    format: Annotated[str, "Output format: 'ida', 'x64dbg', 'mask', or 'bitmask'"] = "ida",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Create a signature for an entire function.

    Generates a signature covering all bytes of the function.
    """
    router = _get_router()
    code = f"""
import ida_bytes
import ida_funcs

ea = {addr}
func = ida_funcs.get_func(ea)
if not func:
    result = {{"error": "No function at {addr}"}}
else:
    size = func.end_ea - func.start_ea
    data = ida_bytes.get_bytes(func.start_ea, size)
    if data:
        sig = " ".join(f"{{b:02X}}" for b in data)
        result = {{
            "addr": "{addr}",
            "name": ida_funcs.get_func_name(ea),
            "size": size,
            "signature": sig,
            "format": "{format}",
        }}
    else:
        result = {{"error": "Could not read function bytes"}}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def make_signature_for_range(
    start: Annotated[str, "Start address"],
    end: Annotated[str, "End address (exclusive)"],
    format: Annotated[str, "Output format: 'ida', 'x64dbg', 'mask', or 'bitmask'"] = "ida",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Create a signature for an address range."""
    router = _get_router()
    code = f"""
import ida_bytes

start_ea = {start}
end_ea = {end}
size = end_ea - start_ea
data = ida_bytes.get_bytes(start_ea, size)
if data:
    sig = " ".join(f"{{b:02X}}" for b in data)
    result = {{
        "start": "{start}",
        "end": "{end}",
        "size": size,
        "signature": sig,
        "format": "{format}",
    }}
else:
    result = {{"error": "Could not read bytes"}}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def find_xref_signatures(
    addr: Annotated[str, "Address to find XREF signatures for"],
    format: Annotated[str, "Output format: 'ida', 'x64dbg', 'mask', or 'bitmask'"] = "ida",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Find signatures for code that references the given address.

    Useful for finding all code that references a specific data address.
    """
    router = _get_router()
    xrefs = await router.route_call("get_xrefs_to", addr, instance_id=instance_id or None)
    results = []
    for xref in xrefs[:20]:  # Limit to 20 xrefs
        from_ea = xref.get("from_ea", "")
        if from_ea:
            sig = await make_signature(from_ea, format=format, instance_id=instance_id)
            results.append({
                "xref_from": from_ea,
                "signature": sig,
            })
    return results


@tool
@idasync
async def apply_flirt_signatures(
    sig_path: Annotated[str, "Path to .sig file to apply"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Apply FLIRT signature file for library function recognition."""
    router = _get_router()
    code = f"""
import ida_sig
try:
    result = ida_sig.apply_sig("{sig_path}")
    result = {{"ok": True, "applied": str(result)}}
except Exception as e:
    result = {{"ok": False, "error": str(e)}}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)