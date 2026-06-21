"""
Python Execution API — tools for executing arbitrary Python in IDA context.
"""

from __future__ import annotations

from typing import Annotated, Any

from .framework import tool, unsafe
from .router.router import ToolRouter
from .sync import idasync


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


@tool
@unsafe
@idasync
async def py_eval(
    code: Annotated[str, "Python code to execute"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Execute arbitrary Python code in IDA context and return result/stdout/stderr.

    WARNING: This is an unsafe operation. The code runs inside IDA's
    Python environment with full access to the IDAPython SDK.
    """
    router = _get_router()
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def py_exec_file(
    file_path: Annotated[str, "Absolute path to a Python script file to execute"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Execute a Python script file in IDA context and return stdout/stderr.

    Unlike py_eval, this runs the entire file with exec() using a single
    shared globals dict, so top-level definitions are visible to all code.
    """
    router = _get_router()
    return await router.route_call("py_exec_file", file_path, instance_id=instance_id or None)