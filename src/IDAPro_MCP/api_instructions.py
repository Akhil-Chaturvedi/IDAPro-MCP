"""
Expanded Instruction API — tools for reading and inspecting instructions.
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
async def get_instruction(
    addr: Annotated[str, "Address to get instruction at"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get instruction details at an address (mnemonic, disassembly, size)."""
    router = _get_router()
    return await router.route_call("get_instruction", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_instructions(
    addr: Annotated[str, "Function address or starting address"],
    count: Annotated[int, "Maximum number of instructions to return"] = 50,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get instructions for a function or address range."""
    router = _get_router()
    return await router.route_call("get_instructions", addr, count, instance_id=instance_id or None)


@tool
@idasync
async def get_operands(
    addr: Annotated[str, "Instruction address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all operands for an instruction at the given address."""
    router = _get_router()
    return await router.route_call("get_operands", addr, instance_id=instance_id or None)


@tool
@idasync
async def get_operand(
    addr: Annotated[str, "Instruction address"],
    index: Annotated[int, "Operand index (0-based)"] = 0,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get a specific operand by index for an instruction."""
    operands = await get_operands(addr, instance_id=instance_id)
    if 0 <= index < len(operands):
        return operands[index]
    return None


@tool
@idasync
async def get_operand_info(
    addr: Annotated[str, "Instruction address"],
    index: Annotated[int, "Operand index (0-based)"] = 0,
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[dict]:
    """Get detailed operand info (type, value, address) for an instruction operand."""
    return await get_operand(addr, index, instance_id=instance_id)


@tool
@idasync
async def get_operands_count(
    addr: Annotated[str, "Instruction address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> int:
    """Get the number of operands for an instruction."""
    operands = await get_operands(addr, instance_id=instance_id)
    return len(operands)


@tool
@idasync
async def get_mnemonic(
    addr: Annotated[str, "Instruction address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the mnemonic of an instruction (e.g., 'mov', 'call', 'jmp')."""
    insn = await get_instruction(addr, instance_id=instance_id)
    if insn:
        return insn.get("mnemonic")
    return None


@tool
@idasync
async def get_disassembly_text(
    addr: Annotated[str, "Instruction address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the full disassembly text of an instruction."""
    insn = await get_instruction(addr, instance_id=instance_id)
    if insn:
        return insn.get("disassembly")
    return None


@tool
@idasync
async def get_instruction_size(
    addr: Annotated[str, "Instruction address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[int]:
    """Get the size of an instruction in bytes."""
    insn = await get_instruction(addr, instance_id=instance_id)
    if insn:
        return insn.get("size")
    return None


@tool
@idasync
async def is_call_instruction(
    addr: Annotated[str, "Instruction address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if the instruction at the given address is a call instruction."""
    mnem = await get_mnemonic(addr, instance_id=instance_id)
    return mnem and mnem.lower() in ("call", "callx")


@tool
@idasync
async def is_jump_instruction(
    addr: Annotated[str, "Instruction address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if the instruction is a jump (conditional or unconditional)."""
    mnem = await get_mnemonic(addr, instance_id=instance_id)
    if not mnem:
        return False
    mnem_lower = mnem.lower()
    return mnem_lower.startswith("j") or mnem_lower in ("jmp", "jmpx")


@tool
@idasync
async def is_ret_instruction(
    addr: Annotated[str, "Instruction address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if the instruction is a return instruction."""
    mnem = await get_mnemonic(addr, instance_id=instance_id)
    return mnem and mnem.lower() in ("ret", "retn", "retf")


@tool
@idasync
async def is_indirect_jump(
    addr: Annotated[str, "Instruction address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if the instruction is an indirect jump or call."""
    mnem = await get_mnemonic(addr, instance_id=instance_id)
    if not mnem:
        return False
    mnem_lower = mnem.lower()
    return "jmp" in mnem_lower or "call" in mnem_lower


@tool
@idasync
async def breaks_flow(
    addr: Annotated[str, "Instruction address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if the instruction breaks sequential flow (ret, jmp, call, etc.)."""
    mnem = await get_mnemonic(addr, instance_id=instance_id)
    if not mnem:
        return False
    mnem_lower = mnem.lower()
    return mnem_lower in ("ret", "retn", "retf", "jmp", "jmpx", "call", "callx")


@tool
@idasync
async def is_conditional_jump(
    addr: Annotated[str, "Instruction address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> bool:
    """Check if the instruction is a conditional jump."""
    mnem = await get_mnemonic(addr, instance_id=instance_id)
    if not mnem:
        return False
    mnem_lower = mnem.lower()
    # Conditional jumps: ja, jae, jb, jbe, jc, je, jg, jge, jl, jle, jna, etc.
    return mnem_lower.startswith("j") and mnem_lower not in ("jmp", "jmpx")


@tool
@idasync
async def get_instruction_bytes(
    addr: Annotated[str, "Instruction address"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> Optional[str]:
    """Get the raw bytes of an instruction as hex."""
    router = _get_router()
    insn = await get_instruction(addr, instance_id=instance_id)
    if insn and insn.get("size"):
        return await router.route_call("get_bytes", addr, insn["size"], instance_id=instance_id or None)
    return None


@tool
@idasync
async def get_instructions_in_range(
    start: Annotated[str, "Start address"],
    end: Annotated[str, "End address (exclusive)"],
    instance_id: Annotated[str, "Instance ID (optional)"] = "",
) -> list[dict]:
    """Get all instructions in an address range."""
    router = _get_router()
    code = f'''
import ida_ua
import idautils

start_ea = {start}
end_ea = {end}
results = []
ea = start_ea
while ea < end_ea:
    insn = ida_ua.insn_t()
    if ida_ua.decode_insn(insn, ea):
        results.append({{
            "ea": hex(insn.ea),
            "mnemonic": insn.get_canon_mnem(),
            "size": insn.size,
        }})
        ea += insn.size
    else:
        ea += 1
    if len(results) >= 500:
        break
result = results
'''
    return await router.route_call("py_eval", code, instance_id=instance_id or None)
