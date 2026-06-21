"""
Modification API — tools for defining, undefining, patching, and renaming code/data.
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
async def define_func(
    addr: Annotated[str, "Address to define function at"],
    end: Annotated[str, "Optional end address (IDA infers bounds if empty)"] = "",
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Define a function at the given address.

    IDA will infer the function bounds unless end is provided.
    """
    router = _get_router()
    return await router.route_call("create_function", addr, instance_id=instance_id or None)


@tool
@idasync
async def undefine(
    addr: Annotated[str, "Address to undefine"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Undefine/delete an item at the given address, converting back to raw bytes."""
    router = _get_router()
    return await router.route_call("delete_function", addr, instance_id=instance_id or None)


@tool
@idasync
async def rename(
    addr: Annotated[str, "Address or name to rename"],
    name: Annotated[str, "New name"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Rename a function, data item, or named location at the given address."""
    router = _get_router()
    return await router.route_call("set_name", addr, name, instance_id=instance_id or None)


@tool
@idasync
async def set_name(
    addr: Annotated[str, "Address to set name at"],
    name: Annotated[str, "Name to set"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Set a name at the given address with default flags."""
    return await rename(addr, name, instance_id=instance_id)


@tool
@idasync
async def delete_name(
    addr: Annotated[str, "Address to delete name from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Delete a name at the given address."""
    router = _get_router()
    return await router.route_call("delete_name", addr, instance_id=instance_id or None)


@tool
@idasync
async def patch_bytes(
    addr: Annotated[str, "Address to patch"],
    data: Annotated[str, "Hex bytes to write (e.g., '9090' or '90 90')"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Patch bytes at a memory address with hex data.

    Patches modify the database; original bytes are saved for revert.
    """
    data = data.replace(" ", "")
    router = _get_router()
    return await router.route_call("patch_bytes", addr, data, instance_id=instance_id or None)


@tool
@idasync
async def patch_asm(
    addr: Annotated[str, "Address to patch assembly at"],
    asm: Annotated[str, "Assembly instruction(s) to assemble and write"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Patch assembly instructions at an address.

    Assembles the given instruction text and writes it to the address.
    """
    router = _get_router()
    return await router.route_call("patch_asm", addr, asm, instance_id=instance_id or None)


@tool
@idasync
async def make_data(
    addr: Annotated[str, "Address to create data at"],
    data_type: Annotated[str, "Data type: 'byte', 'word', 'dword', 'qword', 'float', 'double', 'string'"] = "byte",
    count: Annotated[int, "Number of elements (for arrays)"] = 1,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Create a data item at the given address.

    Converts raw bytes to a typed data item (byte, word, dword, etc.).
    """
    router = _get_router()
    # Use the raw IDAPython approach via py_eval
    type_map = {
        "byte": "ida_bytes.create_byte",
        "word": "ida_bytes.create_word",
        "dword": "ida_bytes.create_dword",
        "qword": "ida_bytes.create_qword",
        "float": "ida_bytes.create_float",
        "double": "ida_bytes.create_double",
    }
    create_fn = type_map.get(data_type)
    if not create_fn:
        return {"error": f"Unknown data type: {data_type}"}

    code = f"""
import ida_bytes
ea = {addr}
for i in range({count}):
    {create_fn}(ea)
    ea += ida_bytes.get_item_size(ea) if ida_bytes.get_item_size(ea) > 0 else {{
        "byte": 1, "word": 2, "dword": 4, "qword": 8, "float": 4, "double": 8
    }}["{data_type}"]
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)