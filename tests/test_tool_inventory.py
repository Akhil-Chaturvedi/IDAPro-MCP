"""
Test script to count and catalog all MCP tools in the IDAPro-MCP server.
Parses source files directly to count tools without importing modules.
"""

import ast
import re
import sys
from pathlib import Path

SRC_DIR = str(Path(__file__).parent.parent / "src")
sys.path.insert(0, SRC_DIR)


def count_tools_in_file(filepath):
    """Count @tool decorated functions by scanning source text."""
    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()

    # Find all function definitions preceded by @tool
    # Pattern: @tool (possibly with other decorators between) then def
    tools = []
    lines = content.split("\n")
    for i, line in enumerate(lines):
        if line.strip().startswith("def ") and "async def " not in line and "def " in line:
            # Look backwards for @tool
            for j in range(i - 1, max(i - 10, -1), -1):
                stripped = lines[j].strip()
                if stripped == "":
                    continue
                if stripped == "@tool":
                    # Extract function name
                    match = re.match(r"(?:async\s+)?def\s+(\w+)\s*\(", line.strip())
                    if match:
                        tools.append(match.group(1))
                    break
                elif stripped.startswith("@") and "tool" not in stripped:
                    continue
                elif not stripped.startswith("@"):
                    break
        elif "async def " in line:
            for j in range(i - 1, max(i - 10, -1), -1):
                stripped = lines[j].strip()
                if stripped == "":
                    continue
                if stripped == "@tool":
                    match = re.match(r"async\s+def\s+(\w+)\s*\(", line.strip())
                    if match:
                        tools.append(match.group(1))
                    break
                elif stripped.startswith("@") and "tool" not in stripped:
                    continue
                elif not stripped.startswith("@"):
                    break

    return {"tools": sorted(tools), "count": len(tools)}


def main():
    api_dir = Path(SRC_DIR) / "IDAPro_MCP"
    api_modules = [
        "api_core.py", "api_query.py", "api_memory.py", "api_instructions.py",
        "api_search.py", "api_import_export.py", "api_segments.py", "api_xrefs.py",
        "api_strings.py", "api_analysis.py", "api_heads.py", "api_names.py",
        "api_hexrays.py", "api_types.py", "api_modify.py", "api_comments.py",
        "api_stack.py", "api_patch.py", "api_sigmaker.py", "api_python.py",
        "api_debug.py", "api_entries.py", "api_info.py", "api_hooks.py", "api_flow.py",
    ]

    print("=" * 80)
    print("IDAPro-MCP Server — Complete Tool Inventory")
    print("=" * 80)

    all_tools = {}
    grand_total = 0

    for module_file in api_modules:
        filepath = api_dir / module_file
        if not filepath.exists():
            print(f"\n  [{module_file}] — FILE NOT FOUND")
            continue
        result = count_tools_in_file(filepath)
        module_name = module_file.replace(".py", "")
        all_tools[module_name] = result
        grand_total += result["count"]
        print(f"\n  [{module_name}] — {result['count']} tools")
        print(f"  {'-' * 60}")
        if "error" in result:
            print(f"    ERROR: {result['error']}")
        else:
            for tool_name in result["tools"]:
                print(f"    ✅ {tool_name}()")
        print()

    print(f"\n{'=' * 80}")
    print(f"SUMMARY")
    print(f"{'=' * 80}")
    print(f"  MCP Tools:          {grand_total}")
    print(f"  API Modules:        {len(all_tools)}")
    print(f"{'=' * 80}")

    categories = [
        ("Core & Server", ["api_core"]),
        ("Function Operations", ["api_query"]),
        ("Memory & Data", ["api_memory"]),
        ("Instructions", ["api_instructions"]),
        ("Search", ["api_search"]),
        ("Imports/Exports/Entries", ["api_import_export", "api_entries"]),
        ("Segments", ["api_segments"]),
        ("Cross-References", ["api_xrefs"]),
        ("Strings", ["api_strings"]),
        ("Analysis & Survey", ["api_analysis"]),
        ("Heads", ["api_heads"]),
        ("Names", ["api_names"]),
        ("Decompilation (Hex-Rays)", ["api_hexrays"]),
        ("Types", ["api_types"]),
        ("Modification", ["api_modify"]),
        ("Comments & Bookmarks", ["api_comments"]),
        ("Stack Frame", ["api_stack"]),
        ("Patches & Undo", ["api_patch"]),
        ("Signatures", ["api_sigmaker"]),
        ("Python Execution", ["api_python"]),
        ("Debugger", ["api_debug"]),
        ("Information", ["api_info"]),
        ("Hooks", ["api_hooks"]),
        ("Control Flow", ["api_flow"]),
    ]

    print(f"\n{'=' * 80}")
    print(f"CATEGORY BREAKDOWN")
    print(f"{'=' * 80}")
    for category, modules in categories:
        cat_count = sum(all_tools.get(m, {}).get("count", 0) for m in modules)
        print(f"  {category:35s} → {cat_count:3d} tools")
    print(f"\n  {'TOTAL':35s} → {grand_total:3d} tools")
    print(f"{'=' * 80}")

    # Coverage check
    print(f"\n{'=' * 80}")
    print(f"COVERAGE CHECK")
    print(f"{'=' * 80}")

    all_actual_tools = set()
    for module_name, result in all_tools.items():
        for tool_name in result["tools"]:
            all_actual_tools.add(tool_name)

    expected_tools = [
        "server_health", "server_warmup", "idb_meta", "idb_save", "idb_open", "idb_list", "idb_close",
        "list_instances", "get_instance_info", "set_active_instance", "close_instance",
        "lookup_funcs", "list_funcs", "func_count", "get_function_flags", "get_function_signature",
        "get_function_comment", "get_function_bounds", "get_functions_in_range", "get_next_function",
        "get_local_variables", "get_local_variable_by_name", "get_local_variable_references",
        "create_function", "delete_function", "set_function_name", "set_function_comment",
        "get_function_type", "get_function_size", "get_function_start", "get_function_end",
        "is_function_thunk", "is_function_library", "is_function_noreturn",
        "get_function_frame_size", "get_function_args_size", "get_function_register_variables",
        "get_function_edges", "get_function_instructions_count",
        "get_bytes", "get_byte", "get_word", "get_dword", "get_qword", "get_float", "get_double",
        "get_int", "get_string", "get_cstring", "get_global_value", "int_convert",
        "get_data_size", "get_data_flags", "get_next_head", "get_prev_head", "get_next_addr", "get_prev_addr",
        "get_instruction", "get_instructions", "get_operands", "get_operand", "get_operand_info",
        "get_operands_count", "get_mnemonic", "get_disassembly_text", "get_instruction_size",
        "is_call_instruction", "is_jump_instruction", "is_ret_instruction", "is_indirect_jump",
        "breaks_flow", "is_conditional_jump", "get_instruction_bytes", "get_instructions_in_range",
        "search_bytes", "search_text", "search_immediate_value", "find_regex",
        "find_binary_sequence", "find_bytes_between", "find_text_between", "find_immediate_between",
        "imports", "exports", "get_entry_points",
        "get_segments", "get_segment_at", "get_segment_by_name", "get_segment_count",
        "get_segment_size", "get_segment_start", "get_segment_end", "get_segment_class",
        "get_segment_bitness", "get_segment_permissions", "get_segment_comment",
        "get_code_segments", "get_data_segments",
        "get_xrefs", "get_xrefs_to", "get_xrefs_from", "get_callers", "get_callees",
        "get_code_refs_to", "get_code_refs_from", "get_data_refs_to", "get_data_refs_from",
        "get_calls_to", "get_calls_from", "get_jumps_to", "get_reads_of", "get_writes_to",
        "get_xref_count", "get_caller_count", "get_callee_count",
        "get_strings", "get_strings_in_range", "get_string_count", "get_string_at",
        "search_strings", "get_strings_by_length", "get_ascii_strings", "get_unicode_strings",
        "analyze_function", "analyze_component", "survey_binary", "trace_data_flow",
        "get_heads", "is_code", "is_data",
        "get_name", "set_name", "delete_name", "force_name", "get_demangled_name",
        "demangle_name", "validate_name", "is_name_public", "is_name_weak",
        "make_name_public", "make_name_non_public", "get_all_names",
        "get_disassembly", "decompile_function", "get_microcode", "get_flowchart",
        "get_basic_blocks", "force_recompile",
        "type_query", "type_inspect", "get_type_at", "get_type_by_name",
        "declare_type", "set_type", "infer_types", "read_struct", "search_structs", "enum_upsert",
        "define_func", "undefine", "rename", "patch_bytes", "patch_asm", "make_data",
        "set_comment", "get_comment", "delete_comment", "set_repeatable_comment",
        "get_repeatable_comment", "set_extra_comment", "get_extra_comments",
        "get_all_comments", "add_bookmark", "get_bookmarks", "delete_bookmark",
        "stack_frame", "declare_stack", "delete_stack",
        "revert_patch", "get_original_bytes", "list_patches", "undo", "redo",
        "make_signature", "make_signature_for_function", "make_signature_for_range",
        "find_xref_signatures", "apply_flirt_signatures",
        "py_eval", "py_exec_file",
        "dbg_start", "dbg_status", "dbg_exit", "dbg_continue", "dbg_run_to",
        "dbg_step_into", "dbg_step_over", "dbg_bps", "dbg_add_bp", "dbg_delete_bp",
        "dbg_toggle_bp", "dbg_regs", "dbg_gpregs", "dbg_regs_named",
        "dbg_read", "dbg_write", "dbg_stacktrace", "dbg_get_threads",
        "get_entry_point_count", "get_entry_point_by_ordinal", "get_entry_point_by_name",
        "get_entry_point_at", "add_entry_point", "rename_entry_point",
        "set_entry_forwarder", "get_entry_forwarders",
        "get_binary_info", "get_architecture_info", "get_compiler_info",
        "get_hexrays_version", "get_processor_info", "get_problems",
        "get_image_size", "get_current_binary_name", "get_analysis_prompt",
        "get_version_info", "get_base_address", "get_input_file_path",
        "get_input_file_md5", "get_input_file_sha256", "get_analysis_status", "wait_for_analysis",
        "install_hook", "install_hexrays_hook", "install_idb_hook", "remove_hooks", "get_hook_info",
        "get_call_graph", "get_data_flow", "get_control_flow", "get_function_complexity",
        "find_critical_paths",
    ]

    found = 0
    missing = []
    for tool_name in expected_tools:
        if tool_name in all_actual_tools:
            found += 1
        else:
            missing.append(tool_name)

    print(f"  Expected tools: {len(expected_tools)}")
    print(f"  Found tools:    {found}")
    print(f"  Coverage:       {found / len(expected_tools) * 100:.1f}%")
    if missing:
        print(f"\n  Missing tools ({len(missing)}):")
        for m in missing:
            print(f"    ❌ {m}()")
    else:
        print(f"\n  ✅ All expected tools are implemented!")
    print(f"{'=' * 80}")


if __name__ == "__main__":
    main()
