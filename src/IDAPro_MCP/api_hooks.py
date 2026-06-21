"""
Hooks API — tools for setting up IDA event callbacks and monitoring.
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
async def install_hook(
    hook_type: Annotated[str, "Hook type: 'idb', 'hexrays', 'debugger'"],
    callback_code: Annotated[str, "Python code for the callback function"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Install an IDA event hook with a custom callback.

    hook_type can be 'idb' (IDB events), 'hexrays' (decompiler events),
    or 'debugger' (debugger events).
    """
    router = _get_router()
    if hook_type == "idb":
        code = f'''
import ida_idp

class CustomIDPHook(ida_idp.IDB_Hooks):
    def __init__(self):
        ida_idp.IDB_Hooks.__init__(self)

{callback_code}

hook = CustomIDPHook()
hook.hook()
result = {{"ok": True, "hook_type": "{hook_type}"}}
'''
    elif hook_type == "hexrays":
        code = f'''
import ida_hexrays

class CustomHexraysHook(ida_hexrays.Hexrays_Hooks):
    def __init__(self):
        ida_hexrays.Hexrays_Hooks.__init__(self)

{callback_code}

hook = CustomHexraysHook()
hook.hook()
result = {{"ok": True, "hook_type": "{hook_type}"}}
'''
    elif hook_type == "debugger":
        code = f'''
import ida_dbg

class CustomDBGHook(ida_dbg.DBG_Hooks):
    def __init__(self):
        ida_dbg.DBG_Hooks.__init__(self)

{callback_code}

hook = CustomDBGHook()
hook.hook()
result = {{"ok": True, "hook_type": "{hook_type}"}}
'''
    else:
        return {"ok": False, "error": f"Unknown hook type: {hook_type}"}
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def install_hexrays_hook(
    callback_code: Annotated[str, "Python code for the Hex-Rays callback"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Install a Hex-Rays decompiler event hook."""
    return await install_hook("hexrays", callback_code, instance_id=instance_id)


@tool
@unsafe
@idasync
async def install_idb_hook(
    callback_code: Annotated[str, "Python code for the IDB callback"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Install an IDB database event hook."""
    return await install_hook("idb", callback_code, instance_id=instance_id)


@tool
@unsafe
@idasync
async def remove_hooks(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Remove all installed hooks."""
    router = _get_router()
    code = '''
import ida_idp
import ida_hexrays
import ida_dbg

removed = []
try:
    ida_idp.IDB_Hooks.unhook_all()
    removed.append("idb")
except:
    pass
try:
    ida_hexrays.Hexrays_Hooks.unhook_all()
    removed.append("hexrays")
except:
    pass
try:
    ida_dbg.DBG_Hooks.unhook_all()
    removed.append("debugger")
except:
    pass
result = {"ok": True, "removed": removed}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@idasync
async def get_hook_info(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get information about installed hooks."""
    router = _get_router()
    code = '''
result = {
    "hooks_installed": False,
    "note": "Hook tracking not available in headless mode"
}
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)
