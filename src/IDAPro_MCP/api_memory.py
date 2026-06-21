"""
Expanded Memory API — tools for reading bytes, integers, strings, floats, and global variables.
"""

from __future__ import annotations

from typing import Annotated, Any, Optional

from .framework import tool
from .router.router import ToolRouter
from .sync import idasync
from .utils import normalize_list_input


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


@tool
@idasync
async def get_bytes(
    addr: Annotated[str, "Address to read from (hex or name)"],
    size: Annotated[int, "Number of bytes to read"] = 64,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> str:
    """Read bytes from memory as a hex string."""
    router = _get_router()
    return await router.route_call("get_bytes", addr, size, instance_id=instance_id or None)


@tool
@idasync
async def get_byte(
    addr: Annotated[str, "Address to read from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Read a single byte from memory."""
    return await get_int(addr, ty="u8", instance_id=instance_id)


@tool
@idasync
async def get_word(
    addr: Annotated[str, "Address to read from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Read a 16-bit word from memory."""
    return await get_int(addr, ty="u16", instance_id=instance_id)


@tool
@idasync
async def get_dword(
    addr: Annotated[str, "Address to read from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Read a 32-bit dword from memory."""
    return await get_int(addr, ty="u32", instance_id=instance_id)


@tool
@idasync
async def get_qword(
    addr: Annotated[str, "Address to read from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Read a 64-bit qword from memory."""
    return await get_int(addr, ty="u64", instance_id=instance_id)


@tool
@idasync
async def get_float(
    addr: Annotated[str, "Address to read from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[float]:
    """Read a 32-bit float from memory."""
    router = _get_router()
    code = f'''
import ida_bytes
import struct
ea = {addr}
data = ida_bytes.get_bytes(ea, 4)
if data and len(data) == 4:
    result = struct.unpack("<f", data)[0]
else:
    result = None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_double(
    addr: Annotated[str, "Address to read from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[float]:
    """Read a 64-bit double from memory."""
    router = _get_router()
    code = f'''
import ida_bytes
import struct
ea = {addr}
data = ida_bytes.get_bytes(ea, 8)
if data and len(data) == 8:
    result = struct.unpack("<d", data)[0]
else:
    result = None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_int(
    addr: Annotated[str, "Address to read from"],
    ty: Annotated[str, "Integer type: u8, u16, u32, u64, i8, i16, i32, i64"] = "u32",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Read an integer value from memory with specified type."""
    router = _get_router()
    return await router.route_call("get_int", addr, ty, instance_id=instance_id or None)


@tool
@idasync
async def get_string(
    addr: Annotated[str, "Address to read string from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Read a string from a memory address."""
    router = _get_router()
    return await router.route_call("get_string", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_cstring(
    addr: Annotated[str, "Address to read C string from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Read a null-terminated C string from memory."""
    router = _get_router()
    code = f'''
import ida_bytes
ea = {addr}
result = ida_bytes.get_strlit_contents(ea, -1, 0)
if result:
    result = result.decode("utf-8", errors="replace")
else:
    result = None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_global_value(
    addr: Annotated[str, "Global variable address or name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Read a global variable value by address or symbol name."""
    router = _get_router()
    return await router.route_call("get_global_value", addr, instance_id=instance_id or None)


@tool
@idasync
def int_convert(
    value: Annotated[str, "Value to convert (e.g., '255', '0xFF', '0b11111111')"],
    from_format: Annotated[str, "Source format: 'hex', 'dec', 'bin', 'oct'"] = "auto",
) -> dict:
    """Convert a number between different representations."""
    if from_format == "auto":
        if value.startswith("0x") or value.startswith("0X"):
            from_format = "hex"
        elif value.startswith("0b") or value.startswith("0B"):
            from_format = "bin"
        elif value.startswith("0o") or value.startswith("0O"):
            from_format = "oct"
        else:
            from_format = "dec"
    base_map = {"hex": 16, "dec": 10, "bin": 2, "oct": 8}
    base = base_map.get(from_format, 10)
    try:
        num = int(value, base)
    except ValueError:
        return {"error": f"Cannot parse '{value}' as {from_format}"}
    result = {"decimal": str(num), "hex": hex(num), "binary": bin(num), "octal": oct(num)}
    if 32 <= num <= 126:
        result["ascii"] = chr(num)
    if num <= 0xFFFFFFFF:
        result["signed_32"] = str(num if num < 0x80000000 else num - 0x100000000)
    if num <= 0xFFFFFFFFFFFFFFFF:
        result["signed_64"] = str(num if num < 0x8000000000000000 else num - 0x10000000000000000)
    return result


@tool
@idasync
async def get_data_size(
    addr: Annotated[str, "Address to get data size at"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Get the size of the data item at the given address."""
    router = _get_router()
    code = f'''
import ida_bytes
ea = {addr}
result = ida_bytes.get_item_size(ea)
if result == 0:
    result = None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_data_flags(
    addr: Annotated[str, "Address to get data flags at"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get the flags (type info) for a data item at the given address."""
    router = _get_router()
    code = f'''
import ida_bytes
ea = {addr}
flags = ida_bytes.get_flags(ea)
result = {{
    "is_code": ida_bytes.is_code(flags),
    "is_data": ida_bytes.is_data(flags),
    "is_unknown": ida_bytes.is_unknown(flags),
    "is_head": ida_bytes.is_head(flags),
    "is_tail": ida_bytes.is_tail(flags),
    "is_byte": ida_bytes.is_byte(flags),
    "is_word": ida_bytes.is_word(flags),
    "is_dword": ida_bytes.is_dword(flags),
    "is_qword": ida_bytes.is_qword(flags),
    "is_float": ida_bytes.is_float(flags),
    "is_string": ida_bytes.is_strlit(flags),
    "is_struct": ida_bytes.is_struct(flags),
}}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_next_head(
    addr: Annotated[str, "Address to find next head after"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the next defined item (head) after the given address."""
    router = _get_router()
    code = f'''
import ida_bytes
ea = {addr}
next_ea = ida_bytes.next_head(ea, 0xFFFFFFFF)
result = hex(next_ea) if next_ea != 0xFFFFFFFF else None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_prev_head(
    addr: Annotated[str, "Address to find previous head before"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the previous defined item (head) before the given address."""
    router = _get_router()
    code = f'''
import ida_bytes
ea = {addr}
prev_ea = ida_bytes.prev_head(ea, 0)
result = hex(prev_ea) if prev_ea != 0xFFFFFFFF else None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_next_addr(
    addr: Annotated[str, "Address to find next address after"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the next address (not necessarily a head) after the given address."""
    router = _get_router()
    code = f'''
import ida_bytes
ea = {addr}
next_ea = ida_bytes.next_addr(ea)
result = hex(next_ea) if next_ea != 0xFFFFFFFF else None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_prev_addr(
    addr: Annotated[str, "Address to find previous address before"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the previous address before the given address."""
    router = _get_router()
    code = f'''
import ida_bytes
ea = {addr}
prev_ea = ida_bytes.prev_addr(ea)
result = hex(prev_ea) if prev_ea != 0xFFFFFFFF else None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)
