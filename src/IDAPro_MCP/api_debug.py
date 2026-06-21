"""
Debugger API — tools for controlling the debugger, breakpoints, registers, and memory.
"""

from __future__ import annotations

from typing import Annotated, Any

from .framework import tool, unsafe
from .router.router import ToolRouter
from .sync import idasync


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


# ===========================================================================
# Debugger Lifecycle
# ===========================================================================


@tool
@unsafe
@idasync
async def dbg_start(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Start a debugger session for the current target.

    Requires the user to have selected a debugger and configured the target.
    """
    router = _get_router()
    code = """
import ida_dbg
if ida_dbg.start_process("", "", ""):
    result = {"ok": True, "state": "running"}
else:
    result = {"ok": False, "error": "Failed to start debugger"}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_status(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Return debugger lifecycle state and current IP if suspended."""
    router = _get_router()
    code = """
import ida_dbg
import ida_idd

state = ida_dbg.get_process_state()
result = {
    "state": state,
    "state_name": "NOTASK" if state == ida_dbg.DSTATE_NOTASK else ("SUSPENDED" if state == ida_dbg.DSTATE_SUSP else ("RUNNING" if state == ida_dbg.DSTATE_RUN else "UNKNOWN")),
    "is_suspended": state == ida_dbg.DSTATE_SUSP,
    "is_running": state == ida_dbg.DSTATE_RUN,
    "is_notask": state == ida_dbg.DSTATE_NOTASK,
}
if state == ida_dbg.DSTATE_SUSP:
    try:
        ip = ida_dbg.get_ip_val()
        result["ip"] = hex(ip)
    except:
        pass
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_exit(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Terminate the active debugger session."""
    router = _get_router()
    code = """
import ida_dbg
if ida_dbg.exit_process():
    result = {"ok": True, "state": "terminated"}
else:
    result = {"ok": False, "error": "Failed to exit debugger"}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_continue(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Resume execution in the active debugger session."""
    router = _get_router()
    code = """
import ida_dbg
if ida_dbg.continue_process():
    result = {"ok": True, "state": "running"}
else:
    result = {"ok": False, "error": "Failed to continue"}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_run_to(
    addr: Annotated[str, "Target execution address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Run the debuggee until the target address is reached."""
    router = _get_router()
    code = f"""
import ida_dbg
ea = {addr}
if ida_dbg.run_to(ea):
    result = {{"ok": True, "addr": "{addr}"}}
else:
    result = {{"ok": False, "error": "Failed to run to address"}}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_step_into(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Execute one instruction, stepping into calls."""
    router = _get_router()
    code = """
import ida_dbg
if ida_dbg.step_into():
    result = {"ok": True}
else:
    result = {"ok": False, "error": "Failed to step into"}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_step_over(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Execute one instruction, stepping over calls."""
    router = _get_router()
    code = """
import ida_dbg
if ida_dbg.step_over():
    result = {"ok": True}
else:
    result = {"ok": False, "error": "Failed to step over"}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


# ===========================================================================
# Breakpoints
# ===========================================================================


@tool
@unsafe
@idasync
async def dbg_bps(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """List all breakpoints with address, enabled status, and condition."""
    router = _get_router()
    code = """
import ida_dbg
import ida_idaapi

bps = []
bpt = ida_dbg.bpt_t()
for i in range(ida_dbg.get_bpt_qty()):
    if ida_dbg.getn_bpt(i, bpt):
        bps.append({
            "address": hex(bpt.ea),
            "enabled": bool(bpt.enabled()),
            "type": str(bpt.type),
        })
result = bps
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_add_bp(
    addr: Annotated[str, "Address to add breakpoint at"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Add a breakpoint at the given address."""
    router = _get_router()
    code = f"""
import ida_dbg
ea = {addr}
if ida_dbg.add_bpt(ea):
    result = {{"ok": True, "addr": "{addr}"}}
else:
    result = {{"ok": False, "error": "Failed to add breakpoint"}}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_delete_bp(
    addr: Annotated[str, "Address to delete breakpoint from"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Delete a breakpoint at the given address."""
    router = _get_router()
    code = f"""
import ida_dbg
ea = {addr}
if ida_dbg.del_bpt(ea):
    result = {{"ok": True, "addr": "{addr}"}}
else:
    result = {{"ok": False, "error": "Failed to delete breakpoint"}}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_toggle_bp(
    addr: Annotated[str, "Address of breakpoint to toggle"],
    enable: Annotated[bool, "True to enable, False to disable"] = True,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Enable or disable a breakpoint."""
    router = _get_router()
    code = f"""
import ida_dbg
ea = {addr}
bpt = ida_dbg.bpt_t()
if ida_dbg.get_bpt(ea, bpt):
    bpt.enabled = {str(enable).lower()}
    ida_dbg.update_bpt(bpt)
    result = {{"ok": True, "addr": "{addr}", "enabled": {str(enable).lower()}}}
else:
    result = {{"ok": False, "error": "Breakpoint not found"}}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


# ===========================================================================
# Registers
# ===========================================================================


@tool
@unsafe
@idasync
async def dbg_regs(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get all registers for the current debugger thread."""
    router = _get_router()
    code = """
import ida_dbg

regs = {}
if ida_dbg.get_process_state() == ida_dbg.DSTATE_SUSP:
    for i in range(ida_dbg.get_reg_qty()):
        name = ida_dbg.get_reg_name(i)
        if name:
            try:
                val = ida_dbg.get_reg_val(name)
                regs[name] = hex(val)
            except Exception:
                pass
result = regs
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_gpregs(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get general-purpose registers for the current thread."""
    router = _get_router()
    code = """
import ida_dbg

regs = {}
if ida_dbg.get_process_state() == ida_dbg.DSTATE_SUSP:
    gp_regs = ["RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP",
                "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
                "RIP", "EFLAGS"]
    for name in gp_regs:
        try:
            val = ida_dbg.get_reg_val(name)
            regs[name] = hex(val)
        except Exception:
            pass
result = regs
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_regs_named(
    names: Annotated[str, "Comma-separated register names (e.g., 'RAX, RBX, RCX')"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Get specific named registers for the current thread."""
    router = _get_router()
    reg_list = [n.strip() for n in names.split(",")]
    regs_str = ", ".join(f'"{n}"' for n in reg_list)
    code = f"""
import ida_dbg

regs = {{}}
if ida_dbg.get_process_state() == ida_dbg.DSTATE_SUSP:
    for name in [{regs_str}]:
        try:
            val = ida_dbg.get_reg_val(name)
            regs[name] = hex(val)
        except Exception:
            regs[name] = None
result = regs
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


# ===========================================================================
# Memory & Stack
# ===========================================================================


@tool
@unsafe
@idasync
async def dbg_read(
    addr: Annotated[str, "Address to read from"],
    size: Annotated[int, "Number of bytes to read"] = 64,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> str:
    """Read debuggee memory from the given address."""
    router = _get_router()
    size = int(size)
    code = f"""
import ida_dbg
ea = {addr}
buf = bytes({size})
n = ida_dbg.read_dbg_memory(ea, buf, {size})
if n and n > 0:
    result = buf[:n].hex()
else:
    result = ""
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_write(
    addr: Annotated[str, "Address to write to"],
    data: Annotated[str, "Hex bytes to write (e.g., '9090')"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> dict:
    """Write bytes to debuggee memory."""
    router = _get_router()
    data = data.replace(" ", "")
    code = f"""
import ida_dbg
ea = {addr}
raw = bytes.fromhex("{data}")
written = ida_dbg.write_dbg_memory(ea, raw, len(raw))
result = {{"ok": True, "addr": "{addr}", "size": written}}
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_stacktrace(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get the current call stack with module and symbol context."""
    router = _get_router()
    code = """
import ida_dbg
import ida_idd

trace = ida_idd.call_stack_t()
callstack = []
if ida_dbg.get_process_state() == ida_dbg.DSTATE_SUSP:
    tid = ida_dbg.get_current_thread()
    if ida_dbg.collect_stack_trace(tid, trace):
        for i in range(trace.depth()):
            ea = trace.get_ea(i)
            name = ida_dbg.get_func_name(ea) or ""
            callstack.append({
                "index": i,
                "ea": hex(ea),
                "name": name,
            })
result = callstack
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)


@tool
@unsafe
@idasync
async def dbg_get_threads(
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """List all debugger threads."""
    router = _get_router()
    code = """
import ida_dbg

threads = []
for i in range(ida_dbg.get_thread_qty()):
    tid = ida_dbg.getn_thread(i)
    name = ida_dbg.get_thread_name(tid) or ""
    threads.append({
        "index": i,
        "tid": tid,
        "name": name,
    })
result = threads
"""
    return await router.route_call("py_eval", code, instance_id=instance_id or None)