"""
Dynamic Tool Registry — manages tool registration and lazy-loading.

Instead of exposing all 245+ tools at once, this registry:
1. Exposes only `discover_tools` and `load_toolset` at startup
2. Dynamically loads tool schemas only when requested
3. Groups related tools into aliased tools with `artifact` parameter
4. Maintains stateful sessions that filter tools by context
"""

from __future__ import annotations

import json
from typing import Any, Optional

from .framework import _REGISTERED_TOOLS


# Tool categories for dynamic discovery
TOOL_CATEGORIES = {
    "core": {
        "description": "Server management and database operations",
        "tools": [
            "server_health", "server_warmup",
            "idb_meta", "idb_save", "idb_open", "idb_list", "idb_close",
            "list_instances", "get_instance_info", "set_active_instance", "close_instance",
        ],
    },
    "functions": {
        "description": "Function query, analysis, and modification",
        "tools": [
            "lookup_funcs", "list_funcs", "func_count",
            "get_function_flags", "get_function_signature", "get_function_comment",
            "get_function_bounds", "get_functions_in_range", "get_next_function",
            "get_local_variables", "get_local_variable_by_name", "get_local_variable_references",
            "create_function", "delete_function", "set_function_name", "set_function_comment",
            "get_function_type", "get_function_size", "get_function_start", "get_function_end",
            "is_function_thunk", "is_function_library", "is_function_noreturn",
            "get_function_frame_size", "get_function_args_size", "get_function_register_variables",
            "get_function_edges", "get_function_instructions_count",
        ],
    },
    "memory": {
        "description": "Memory and data reading/writing operations",
        "tools": [
            "get_bytes", "get_byte", "get_word", "get_dword", "get_qword",
            "get_float", "get_double", "get_int", "get_string", "get_cstring",
            "get_global_value", "int_convert",
            "get_data_size", "get_data_flags", "get_next_head", "get_prev_head",
            "get_next_addr", "get_prev_addr",
        ],
    },
    "instructions": {
        "description": "Instruction inspection and analysis",
        "tools": [
            "get_instruction", "get_instructions", "get_operands", "get_operand",
            "get_operand_info", "get_operands_count", "get_mnemonic",
            "get_disassembly_text", "get_instruction_size",
            "is_call_instruction", "is_jump_instruction", "is_ret_instruction",
            "is_indirect_jump", "breaks_flow", "is_conditional_jump",
            "get_instruction_bytes", "get_instructions_in_range",
        ],
    },
    "search": {
        "description": "Search operations for bytes, text, and patterns",
        "tools": [
            "search_bytes", "search_text", "search_immediate_value", "find_regex",
            "find_binary_sequence", "find_bytes_between", "find_text_between",
            "find_immediate_between",
        ],
    },
    "imports_exports": {
        "description": "Import, export, and entry point operations",
        "tools": [
            "imports", "exports", "get_entry_points",
            "get_entry_point_count", "get_entry_point_by_ordinal",
            "get_entry_point_by_name", "get_entry_point_at",
            "add_entry_point", "rename_entry_point", "set_entry_forwarder",
            "get_entry_forwarders",
        ],
    },
    "segments": {
        "description": "Memory segment operations",
        "tools": [
            "get_segments", "get_segment_at", "get_segment_by_name",
            "get_segment_count", "get_segment_size", "get_segment_start",
            "get_segment_end", "get_segment_class", "get_segment_bitness",
            "get_segment_permissions", "get_segment_comment",
            "get_code_segments", "get_data_segments",
        ],
    },
    "xrefs": {
        "description": "Cross-reference and call graph operations",
        "tools": [
            "get_xrefs", "get_xrefs_to", "get_xrefs_from",
            "get_callers", "get_callees",
            "get_code_refs_to", "get_code_refs_from",
            "get_data_refs_to", "get_data_refs_from",
            "get_calls_to", "get_calls_from", "get_jumps_to",
            "get_reads_of", "get_writes_to",
            "get_xref_count", "get_caller_count", "get_callee_count",
        ],
    },
    "strings": {
        "description": "String listing and search operations",
        "tools": [
            "get_strings", "get_strings_in_range", "get_string_count",
            "get_string_at", "search_strings", "get_strings_by_length",
            "get_ascii_strings", "get_unicode_strings",
        ],
    },
    "analysis": {
        "description": "Binary analysis and survey operations",
        "tools": [
            "analyze_function", "analyze_component",
            "survey_binary", "trace_data_flow",
        ],
    },
    "decompilation": {
        "description": "Hex-Rays decompiler operations",
        "tools": [
            "get_disassembly", "decompile_function", "get_microcode",
            "get_flowchart", "get_basic_blocks", "force_recompile",
        ],
    },
    "types": {
        "description": "Type system operations",
        "tools": [
            "type_query", "type_inspect", "get_type_at", "get_type_by_name",
            "declare_type", "set_type", "infer_types",
            "read_struct", "search_structs", "enum_upsert",
        ],
    },
    "modification": {
        "description": "Code and data modification operations",
        "tools": [
            "define_func", "undefine", "rename", "patch_bytes", "patch_asm",
            "make_data",
        ],
    },
    "comments": {
        "description": "Comment and bookmark operations",
        "tools": [
            "set_comment", "get_comment", "delete_comment",
            "set_repeatable_comment", "get_repeatable_comment",
            "set_extra_comment", "get_extra_comments", "get_all_comments",
            "add_bookmark", "get_bookmarks", "delete_bookmark",
        ],
    },
    "stack": {
        "description": "Stack frame operations",
        "tools": [
            "stack_frame", "declare_stack", "delete_stack",
        ],
    },
    "patches": {
        "description": "Patch management and undo/redo operations",
        "tools": [
            "revert_patch", "get_original_bytes", "list_patches",
            "undo", "redo",
        ],
    },
    "signatures": {
        "description": "Signature generation and FLIRT operations",
        "tools": [
            "make_signature", "make_signature_for_function",
            "make_signature_for_range", "find_xref_signatures",
            "apply_flirt_signatures",
        ],
    },
    "python": {
        "description": "Python code execution in IDA context",
        "tools": [
            "py_eval", "py_exec_file",
        ],
    },
    "debugger": {
        "description": "Debugger lifecycle, breakpoints, registers, and memory",
        "tools": [
            "dbg_start", "dbg_status", "dbg_exit", "dbg_continue",
            "dbg_run_to", "dbg_step_into", "dbg_step_over",
            "dbg_bps", "dbg_add_bp", "dbg_delete_bp", "dbg_toggle_bp",
            "dbg_regs", "dbg_gpregs", "dbg_regs_named",
            "dbg_read", "dbg_write", "dbg_stacktrace", "dbg_get_threads",
        ],
    },
    "info": {
        "description": "Binary metadata and version information",
        "tools": [
            "get_binary_info", "get_architecture_info", "get_compiler_info",
            "get_hexrays_version", "get_processor_info", "get_problems",
            "get_image_size", "get_current_binary_name", "get_analysis_prompt",
            "get_version_info", "get_base_address", "get_input_file_path",
            "get_input_file_md5", "get_input_file_sha256",
            "get_analysis_status", "wait_for_analysis",
        ],
    },
    "hooks": {
        "description": "IDA event hook installation and management",
        "tools": [
            "install_hook", "install_hexrays_hook", "install_idb_hook",
            "remove_hooks", "get_hook_info",
        ],
    },
    "flow": {
        "description": "Control flow and call graph analysis",
        "tools": [
            "get_call_graph", "get_data_flow", "get_control_flow",
            "get_function_complexity", "find_critical_paths",
        ],
    },
    "names": {
        "description": "Name/symbol operations",
        "tools": [
            "get_name", "set_name", "delete_name", "force_name",
            "get_demangled_name", "demangle_name", "validate_name",
            "is_name_public", "is_name_weak",
            "make_name_public", "make_name_non_public", "get_all_names",
        ],
    },
    "heads": {
        "description": "Head (defined item) operations",
        "tools": [
            "get_heads", "is_code", "is_data",
        ],
    },
}

# Aliased tools — group many tools into one with an artifact parameter
ALIASED_TOOLS = {
    "inspect": {
        "description": "Inspect any binary artifact by type",
        "parameters": {
            "artifact": {
                "type": "string",
                "description": "What to inspect",
                "enum": [
                    "function", "instruction", "segment", "string",
                    "import", "export", "entry_point", "name",
                    "type", "struct", "xref", "comment", "bookmark",
                    "patch", "problem", "head",
                ],
            },
            "addr": {
                "type": "string",
                "description": "Address or name (optional)",
            },
            "filter": {
                "type": "string",
                "description": "Search filter (optional)",
            },
            "instance_id": {
                "type": "string",
                "description": "Instance ID (optional)",
            },
        },
        "internal_mapping": {
            "function": "lookup_funcs",
            "instruction": "get_instruction",
            "segment": "get_segments",
            "string": "get_strings",
            "import": "imports",
            "export": "exports",
            "entry_point": "get_entry_points",
            "name": "get_name",
            "type": "type_query",
            "struct": "search_structs",
            "xref": "get_xrefs",
            "comment": "get_comment",
            "bookmark": "get_bookmarks",
            "patch": "list_patches",
            "problem": "get_problems",
            "head": "get_heads",
        },
    },
    "analyze": {
        "description": "Analyze a function or the entire binary",
        "parameters": {
            "target": {
                "type": "string",
                "description": "What to analyze",
                "enum": ["function", "binary", "component", "data_flow"],
            },
            "addr": {
                "type": "string",
                "description": "Address or name (required for function/component/data_flow)",
            },
            "instance_id": {
                "type": "string",
                "description": "Instance ID (optional)",
            },
        },
        "internal_mapping": {
            "function": "analyze_function",
            "binary": "survey_binary",
            "component": "analyze_component",
            "data_flow": "trace_data_flow",
        },
    },
    "modify": {
        "description": "Modify code, data, names, or comments",
        "parameters": {
            "action": {
                "type": "string",
                "description": "Modification action",
                "enum": [
                    "patch_bytes", "patch_asm", "rename", "define_func",
                    "undefine", "make_data", "set_comment", "delete_comment",
                    "set_name", "delete_name", "undo", "redo",
                ],
            },
            "addr": {
                "type": "string",
                "description": "Address or name",
            },
            "value": {
                "type": "string",
                "description": "Value/data/name for the action",
            },
            "instance_id": {
                "type": "string",
                "description": "Instance ID (optional)",
            },
        },
        "internal_mapping": {
            "patch_bytes": "patch_bytes",
            "patch_asm": "patch_asm",
            "rename": "rename",
            "define_func": "define_func",
            "undefine": "undefine",
            "make_data": "make_data",
            "set_comment": "set_comment",
            "delete_comment": "delete_comment",
            "set_name": "set_name",
            "delete_name": "delete_name",
            "undo": "undo",
            "redo": "redo",
        },
    },
    "debug": {
        "description": "Control the debugger and inspect debug state",
        "parameters": {
            "action": {
                "type": "string",
                "description": "Debugger action",
                "enum": [
                    "start", "status", "exit", "continue", "run_to",
                    "step_into", "step_over", "list_bps", "add_bp",
                    "delete_bp", "toggle_bp", "registers", "stacktrace",
                    "read_memory", "write_memory", "threads",
                ],
            },
            "addr": {
                "type": "string",
                "description": "Address (for run_to, add_bp, etc.)",
            },
            "instance_id": {
                "type": "string",
                "description": "Instance ID (optional)",
            },
        },
        "internal_mapping": {
            "start": "dbg_start",
            "status": "dbg_status",
            "exit": "dbg_exit",
            "continue": "dbg_continue",
            "run_to": "dbg_run_to",
            "step_into": "dbg_step_into",
            "step_over": "dbg_step_over",
            "list_bps": "dbg_bps",
            "add_bp": "dbg_add_bp",
            "delete_bp": "dbg_delete_bp",
            "toggle_bp": "dbg_toggle_bp",
            "registers": "dbg_regs",
            "stacktrace": "dbg_stacktrace",
            "read_memory": "dbg_read",
            "write_memory": "dbg_write",
            "threads": "dbg_get_threads",
        },
    },
    "search": {
        "description": "Search the binary for patterns, text, or values",
        "parameters": {
            "type": {
                "type": "string",
                "description": "Search type",
                "enum": ["bytes", "text", "immediate", "regex", "strings"],
            },
            "pattern": {
                "type": "string",
                "description": "Search pattern (hex for bytes, text for text, etc.)",
            },
            "case_sensitive": {
                "type": "boolean",
                "description": "Case-sensitive search (default: false)",
            },
            "instance_id": {
                "type": "string",
                "description": "Instance ID (optional)",
            },
        },
        "internal_mapping": {
            "bytes": "search_bytes",
            "text": "search_text",
            "immediate": "search_immediate_value",
            "regex": "find_regex",
            "strings": "search_strings",
        },
    },
}


class DynamicToolRegistry:
    """Manages dynamic tool registration and lazy-loading."""

    def __init__(self):
        self._loaded_tools: set[str] = set()
        self._session_context: Optional[str] = None
        self._mode: str = "dynamic"  # "dynamic", "aliased", or "full"

    def set_mode(self, mode: str) -> None:
        """Set the tool exposure mode.

        - 'dynamic': Only expose discover_tools + load_toolset initially
        - 'aliased': Expose only the 5 aliased tools + discover_categories
        - 'full': Expose all 245 tools (for testing)
        """
        self._mode = mode

    def set_session_context(self, context: str) -> None:
        """Set the current session context to filter relevant tools."""
        self._session_context = context

    def get_visible_tools(self) -> list[dict]:
        """Get the list of tools visible to the LLM based on current mode and session context."""
        if self._mode == "full":
            return self._get_all_tools()

        if self._mode == "aliased":
            return self._get_aliased_tools()

        # Dynamic mode — check session context
        if self._session_context == "binary_loaded":
            # After open_target(), expose the most commonly used categories
            # plus the discovery tools for loading more
            common_tools = self._get_discovery_tools()
            # Also pre-load the most commonly used categories
            for cat in ["functions", "memory", "search", "info", "segments", "xrefs", "strings"]:
                common_tools.extend(self.get_category_tools(cat))
            return common_tools

        # No session — only expose discovery + management tools
        return self._get_discovery_tools()

    def _get_discovery_tools(self) -> list[dict]:
        """Return only the discovery and management tools."""
        return [
            {
                "name": "discover_categories",
                "description": "Discover available tool categories. Returns a list of all categories with descriptions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                },
            },
            {
                "name": "load_toolset",
                "description": "Load a specific toolset by category name. After calling this, the tools in that category become available.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "category": {
                            "type": "string",
                            "description": "Category name to load tools for",
                            "enum": list(TOOL_CATEGORIES.keys()),
                        },
                    },
                    "required": ["category"],
                },
            },
            {
                "name": "open_target",
                "description": "Open a binary for analysis. After calling this, context-relevant tools (functions, memory, search, info, segments, xrefs, strings) become available automatically. Use load_toolset() to load additional categories.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Path to the binary file",
                        },
                    },
                    "required": ["path"],
                },
            },
            {
                "name": "close_target",
                "description": "Close the current target and return to discovery mode.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                },
            },
            {
                "name": "list_resources",
                "description": "List all available resource URIs. Resources are read-only data endpoints like 'ida://idb/metadata' or 'ida://function/{addr}'.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                },
            },
        ]

    def _get_aliased_tools(self) -> list[dict]:
        """Return only the 5 aliased meta-tools."""
        tools = []
        for name, config in ALIASED_TOOLS.items():
            tools.append({
                "name": name,
                "description": config["description"],
                "inputSchema": {
                    "type": "object",
                    "properties": config["parameters"],
                    "required": [p for p, c in config["parameters"].items()
                                 if p not in ("instance_id", "filter", "value", "addr", "case_sensitive")],
                },
            })
        # Also add the discovery tools
        tools.extend(self._get_discovery_tools())
        return tools

    def _get_all_tools(self) -> list[dict]:
        """Return all registered tools (full mode) as dicts."""
        discovery = self._get_discovery_tools()
        discovery_names = {t["name"] for t in discovery}
        # Add all tools from all categories
        category_tools = []
        for cat_id in TOOL_CATEGORIES:
            for t in self.get_category_tools(cat_id):
                if t["name"] not in discovery_names:
                    category_tools.append(t)
        return discovery + category_tools

    def get_category_tools(self, category: str) -> list[dict]:
        """Get the tool schemas for a specific category."""
        if category not in TOOL_CATEGORIES:
            return []

        tool_names = TOOL_CATEGORIES[category]["tools"]
        tools = []
        for name in tool_names:
            meta = _REGISTERED_TOOLS.get(name)
            if meta:
                tools.append(self._build_tool_schema(name, meta))
        return tools

    def _build_tool_schema(self, name: str, meta: dict) -> dict:
        """Build an MCP tool schema from registered metadata."""
        import inspect

        sig = meta["signature"]
        properties = {}
        required = []

        for param_name, param in sig.parameters.items():
            if param_name == "self":
                continue

            param_type = "string"
            if param.annotation is not inspect.Parameter.empty:
                origin = getattr(param.annotation, "__origin__", None)
                if origin is list:
                    param_type = "array"
                elif origin is dict:
                    param_type = "object"
                elif param.annotation is bool:
                    param_type = "boolean"
                elif param.annotation is int:
                    param_type = "integer"
                elif param.annotation is float:
                    param_type = "number"

            description = ""
            if hasattr(param.annotation, "__metadata__"):
                description = param.annotation.__metadata__[0]

            properties[param_name] = {"type": param_type, "description": description}
            if param.default is inspect.Parameter.empty:
                required.append(param_name)

        return {
            "name": name,
            "description": meta["description"],
            "inputSchema": {
                "type": "object",
                "properties": properties,
                "required": required,
            },
        }

    def resolve_aliased_call(self, tool_name: str, arguments: dict) -> tuple[str, dict]:
        """Resolve an aliased tool call to the actual internal tool.

        Returns (internal_tool_name, mapped_arguments).
        """
        if tool_name not in ALIASED_TOOLS:
            return tool_name, arguments

        config = ALIASED_TOOLS[tool_name]
        mapping = config.get("internal_mapping", {})

        if tool_name == "inspect":
            artifact = arguments.get("artifact", "")
            internal = mapping.get(artifact)
            if not internal:
                raise ValueError(f"Unknown artifact: {artifact}")
            # Map arguments
            new_args = {"instance_id": arguments.get("instance_id", "")}
            if arguments.get("addr"):
                new_args["queries"] = arguments["addr"]
            if arguments.get("filter"):
                new_args["filter"] = arguments["filter"]
            return internal, new_args

        elif tool_name == "analyze":
            target = arguments.get("target", "")
            internal = mapping.get(target)
            if not internal:
                raise ValueError(f"Unknown target: {target}")
            new_args = {"instance_id": arguments.get("instance_id", "")}
            if arguments.get("addr"):
                new_args["addr"] = arguments["addr"]
            if target == "component":
                new_args["addrs"] = arguments.get("addr", "")
            return internal, new_args

        elif tool_name == "modify":
            action = arguments.get("action", "")
            internal = mapping.get(action)
            if not internal:
                raise ValueError(f"Unknown action: {action}")
            new_args = {"instance_id": arguments.get("instance_id", "")}
            if arguments.get("addr"):
                new_args["addr"] = arguments["addr"]
            if arguments.get("value"):
                if action in ("rename", "set_name", "set_comment"):
                    new_args["name" if action in ("rename", "set_name") else "comment"] = arguments["value"]
                elif action in ("patch_bytes",):
                    new_args["data"] = arguments["value"]
                elif action in ("patch_asm",):
                    new_args["asm"] = arguments["value"]
            return internal, new_args

        elif tool_name == "debug":
            action = arguments.get("action", "")
            internal = mapping.get(action)
            if not internal:
                raise ValueError(f"Unknown debug action: {action}")
            new_args = {"instance_id": arguments.get("instance_id", "")}
            if arguments.get("addr") and action in ("run_to", "add_bp", "delete_bp", "toggle_bp", "read_memory", "write_memory"):
                new_args["addr"] = arguments["addr"]
            return internal, new_args

        elif tool_name == "search":
            search_type = arguments.get("type", "")
            internal = mapping.get(search_type)
            if not internal:
                raise ValueError(f"Unknown search type: {search_type}")
            new_args = {"instance_id": arguments.get("instance_id", "")}
            if search_type == "bytes":
                new_args["pattern"] = arguments.get("pattern", "")
            elif search_type == "text":
                new_args["text"] = arguments.get("pattern", "")
                new_args["case_sensitive"] = arguments.get("case_sensitive", False)
            elif search_type == "immediate":
                new_args["value"] = int(arguments.get("pattern", "0"), 0)
            elif search_type == "regex":
                new_args["pattern"] = arguments.get("pattern", "")
            elif search_type == "strings":
                new_args["query"] = arguments.get("pattern", "")
            return internal, new_args

        return tool_name, arguments


# Global registry instance
_registry: Optional[DynamicToolRegistry] = None


def get_registry() -> DynamicToolRegistry:
    """Get the global tool registry instance."""
    global _registry
    if _registry is None:
        _registry = DynamicToolRegistry()
    return _registry
