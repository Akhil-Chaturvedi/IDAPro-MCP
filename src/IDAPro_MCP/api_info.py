"""
Information API — tools for querying binary metadata, architecture, and analysis info.
"""

from __future__ import annotations

from typing import Annotated, Any, Optional

from .framework import tool
from .router.router import ToolRouter
from .sync import idasync
from .api_query import func_count
from .api_segments import get_segments
from .api_strings import get_string_count


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


@tool
@idasync
async def get_binary_info(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get comprehensive binary file information."""
    router = _get_router()
    return await router.route_call("get_metadata", instance_id=instance_id or None)


@tool
@idasync
async def get_architecture_info(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get processor/architecture information."""
    router = _get_router()
    code = '''
import idc
import idaapi
result = {
    "processor": idc.get_processor_name(),
    "bitness": 64 if idaapi.inf_is_64bit() else 32,
    "is_64bit": idaapi.inf_is_64bit(),
    "is_32bit": not idaapi.inf_is_64bit(),
    "is_16bit": False,
}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_compiler_info(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get compiler information."""
    router = _get_router()
    code = '''
import ida_typeinf
import ida_ida
cc = ida_ida.compiler_info_t()
ida_ida.inf_get_cc(cc)
result = {
    "compiler": ida_typeinf.get_compiler_name(cc.id),
    "abi": ida_typeinf.get_abi_name(),
}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_hexrays_version(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Check if Hex-Rays decompiler is available and get its version."""
    router = _get_router()
    code = '''
try:
    import ida_hexrays
    if ida_hexrays.init_hexrays_plugin():
        result = ida_hexrays.get_hexrays_version()
    else:
        result = None
except:
    result = None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_processor_info(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get processor type and features."""
    return await get_architecture_info(instance_id=instance_id)


@tool
@idasync
async def get_problems(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get analysis problems/warnings."""
    router = _get_router()
    code = '''
import ida_problems
import ida_idaapi
results = []
for ptype in [ida_problems.PR_NOBASE, ida_problems.PR_NONAME, ida_problems.PR_NOFOP,
              ida_problems.PR_NOCMT, ida_problems.PR_NOXREFS, ida_problems.PR_JUMP,
              ida_problems.PR_DISASM, ida_problems.PR_HEAD, ida_problems.PR_ILLADDR,
              ida_problems.PR_MANYLINES, ida_problems.PR_BADSTACK, ida_problems.PR_ATTN,
              ida_problems.PR_FINAL, ida_problems.PR_ROLLED, ida_problems.PR_COLLISION,
              ida_problems.PR_DECIMP]:
    ea = ida_problems.get_problem(ptype, ida_idaapi.BADADDR)
    while ea != ida_idaapi.BADADDR:
        results.append({
            "address": hex(ea),
            "type": ida_problems.get_problem_name(ptype),
        })
        ea = ida_problems.get_problem(ptype, ea + 1)
result = results
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_image_size(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Get the image size of the binary."""
    router = _get_router()
    code = '''
import ida_ida
omin = ida_ida.inf_get_omin_ea()
omax = ida_ida.inf_get_omax_ea()
result = omax - omin
if result == 0:
    result = None
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_current_binary_name(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the name of the currently loaded binary."""
    router = _get_router()
    code = '''
import ida_nalt
import os
result = ida_nalt.get_input_file_path()
if result:
    result = os.path.basename(result)
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_analysis_prompt(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> str:
    """Get a summary prompt describing the current binary for AI analysis."""
    info = await get_binary_info(instance_id=instance_id)
    n_funcs = await func_count(instance_id=instance_id)
    seg_count = len(await get_segments(instance_id=instance_id))
    str_count = await get_string_count(instance_id=instance_id)
    return (
        f"Binary: {info.get('path', 'unknown')}\n"
        f"Architecture: {info.get('architecture', 'unknown')}\n"
        f"Bitness: {info.get('bitness', 'unknown')}\n"
        f"Functions: {n_funcs}\n"
        f"Segments: {seg_count}\n"
        f"Strings: {str_count}"
    )


@tool
@idasync
async def get_version_info(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get IDA Pro version information."""
    router = _get_router()
    code = '''
import idaapi
result = {
    "kernel_version": idaapi.get_kernel_version(),
}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_base_address(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the base address of the binary."""
    router = _get_router()
    code = '''
import ida_nalt
result = hex(ida_nalt.get_imagebase())
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_input_file_path(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the full path to the input file."""
    router = _get_router()
    code = '''
import ida_nalt
result = ida_nalt.get_input_file_path()
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_input_file_md5(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the MD5 hash of the input file."""
    router = _get_router()
    code = '''
import ida_nalt
result = ida_nalt.retrieve_input_file_md5()
if result:
    result = result.hex()
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_input_file_sha256(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the SHA256 hash of the input file."""
    router = _get_router()
    code = '''
import ida_nalt
result = ida_nalt.retrieve_input_file_sha256()
if result:
    result = result.hex()
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_analysis_status(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get the current analysis status."""
    router = _get_router()
    code = '''
import ida_auto
result = {
    "is_auto_enabled": ida_auto.is_auto_enabled(),
    "is_analysis_complete": ida_auto.auto_is_ok(),
}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def wait_for_analysis(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Wait for auto-analysis to complete."""
    router = _get_router()
    code = '''
import ida_auto
ida_auto.auto_wait()
result = {"ok": True}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)
