"""
MCP Resources for IDA Pro — read-only data accessible via URI patterns.

Resources are different from tools — they represent data that can be
read/accessed via URI patterns like `ida://idb/metadata`.

Resource URIs:
  ida://idb/metadata        — IDB metadata (path, arch, base, hashes)
  ida://idb/segments       — All memory segments with permissions
  ida://idb/entrypoints    — Entry points (main, TLS callbacks)
  ida://cursor             — Current cursor position
  ida://selection          — Current selection range
  ida://types              — All registered types
  ida://structs            — All structs
  ida://struct/{name}      — Specific struct by name
  ida://import/{name}      — Specific import by name
  ida://export/{name}      — Specific export by name
  ida://xrefs/from/{addr}  — Xrefs from an address
  ida://functions          — All functions
  ida://strings            — All strings
  ida://names              — All named locations
  ida://problems           — Analysis problems
  ida://patches            — All patches
  ida://bookmarks          — All bookmarks
"""

from __future__ import annotations

import json
from typing import Any, Optional

from .router.router import ToolRouter


def _get_router() -> ToolRouter:
    from .api_core import get_router
    return get_router()


async def resolve_resource(uri: str, instance_id: str = "") -> dict:
    """Resolve a resource URI to its data.

    Args:
        uri: The resource URI (e.g., 'ida://idb/metadata')
        instance_id: Optional instance ID

    Returns:
        Dict with 'uri', 'mimeType', and 'text' fields
    """
    router = _get_router()
    iid = instance_id or None

    # Parse the URI
    if not uri.startswith("ida://"):
        return {"uri": uri, "error": f"Unknown URI scheme: {uri}"}

    path = uri[6:]  # Remove 'ida://' prefix

    try:
        if path == "idb/metadata":
            data = await router.route_call("get_metadata", instance_id=iid)
            return _make_resource(uri, data)

        elif path == "idb/segments":
            data = await router.route_call("get_segments", instance_id=iid)
            return _make_resource(uri, data)

        elif path == "idb/entrypoints":
            data = await router.route_call("get_entry_points", instance_id=iid)
            return _make_resource(uri, data)

        elif path == "cursor":
            data = await router.route_call("get_screen_ea", instance_id=iid)
            return _make_resource(uri, data)

        elif path == "selection":
            data = await router.route_call("get_selection", instance_id=iid)
            return _make_resource(uri, data)

        elif path == "types":
            data = await router.route_call("get_types", instance_id=iid)
            return _make_resource(uri, data)

        elif path == "structs":
            data = await router.route_call("get_types", instance_id=iid)
            structs = [t for t in (data or []) if "struct" in t.get("kind", "").lower()]
            return _make_resource(uri, structs)

        elif path == "functions":
            data = await router.route_call("list_functions", 0, 10000, instance_id=iid)
            return _make_resource(uri, data or [])

        elif path == "strings":
            data = await router.route_call("get_strings", instance_id=iid)
            return _make_resource(uri, data or [])

        elif path == "names":
            code = '''
import idautils
results = []
for ea, name in idautils.Names():
    results.append({"address": hex(ea), "name": name})
result = results[:1000]
'''
            data = await router.route_call("py_eval", code, instance_id=iid)
            return _make_resource(uri, data)

        elif path == "problems":
            code = '''
import ida_problems
results = []
problem = ida_problems.problem_t()
for i in range(ida_problems.get_problem_qty()):
    if ida_problems.get_problem(i, problem):
        results.append({"address": hex(problem.ea), "type": str(problem.type)})
result = results
'''
            data = await router.route_call("py_eval", code, instance_id=iid)
            return _make_resource(uri, data)

        elif path == "patches":
            code = '''
import ida_bytes
import ida_segment
patches = []
for i in range(ida_segment.get_segm_qty()):
    seg = ida_segment.getnseg(i)
    if not seg:
        continue
    for ea in range(seg.start_ea, seg.end_ea):
        if ida_bytes.is_patched(ea):
            orig = ida_bytes.get_original_byte(ea)
            curr = ida_bytes.get_byte(ea)
            if orig != curr:
                patches.append({"addr": hex(ea), "original": hex(orig), "current": hex(curr)})
result = patches[:1000]
'''
            data = await router.route_call("py_eval", code, instance_id=iid)
            return _make_resource(uri, data)

        elif path == "bookmarks":
            code = '''
import ida_moves
results = []
bms = ida_moves.bookmarks_t()
for i in range(bms.size()):
    ea = bms[i]
    if ea != 0xFFFFFFFFFFFFFFFF:
        desc = bms.get_desc(ea) or ""
        results.append({"address": hex(ea), "name": desc})
result = results
'''
            data = await router.route_call("py_eval", code, instance_id=iid)
            return _make_resource(uri, data)

        elif path.startswith("function/"):
            addr_or_name = path[9:]
            data = await router.route_call("get_function", addr_or_name, instance_id=iid)
            if not data:
                data = await router.route_call("get_function_by_name", addr_or_name, instance_id=iid)
            return _make_resource(uri, data or {"error": f"Function not found: {addr_or_name}"})

        elif path.startswith("function/callers/"):
            addr = path[17:]
            data = await router.route_call("get_callers", addr, instance_id=iid)
            return _make_resource(uri, data or [])

        elif path.startswith("function/callees/"):
            addr = path[17:]
            data = await router.route_call("get_callees", addr, instance_id=iid)
            return _make_resource(uri, data or [])

        elif path.startswith("function/pseudocode/"):
            addr = path[21:]
            data = await router.route_call("get_pseudocode", addr, instance_id=iid)
            return _make_resource(uri, data or [])

        elif path.startswith("function/disassembly/"):
            addr = path[21:]
            data = await router.route_call("get_disassembly", addr, 50, instance_id=iid)
            return _make_resource(uri, data or [])

        elif path.startswith("instruction/"):
            addr = path[12:]
            data = await router.route_call("get_instruction", addr, instance_id=iid)
            return _make_resource(uri, data or {"error": f"No instruction at {addr}"})

        elif path.startswith("segment/"):
            addr_or_name = path[8:]
            data = await router.route_call("get_segment_at", addr_or_name, instance_id=iid)
            if not data:
                data = await router.route_call("get_segment_by_name", addr_or_name, instance_id=iid)
            return _make_resource(uri, data or {"error": f"Segment not found: {addr_or_name}"})

        elif path.startswith("struct/"):
            name = path[7:]
            data = await router.route_call("get_type_by_name", name, instance_id=iid)
            return _make_resource(uri, data or {"error": f"Struct not found: {name}"})

        elif path.startswith("import/"):
            name = path[7:]
            all_imports = await router.route_call("get_imports", instance_id=iid)
            for imp in (all_imports or []):
                if name in imp.get("name", ""):
                    return _make_resource(uri, imp)
            return _make_resource(uri, {"error": f"Import not found: {name}"})

        elif path.startswith("export/"):
            name = path[7:]
            entries = await router.route_call("get_entry_points", instance_id=iid)
            for entry in (entries or []):
                if entry.get("name") == name:
                    return _make_resource(uri, entry)
            return _make_resource(uri, {"error": f"Export not found: {name}"})

        elif path.startswith("xrefs/from/"):
            addr = path[11:]
            data = await router.route_call("get_xrefs_from", addr, instance_id=iid)
            return _make_resource(uri, data or [])

        elif path.startswith("xrefs/to/"):
            addr = path[9:]
            data = await router.route_call("get_xrefs_to", addr, instance_id=iid)
            return _make_resource(uri, data or [])

        elif path.startswith("memory/"):
            parts = path[7:].split("/", 1)
            addr = parts[0]
            size = int(parts[1]) if len(parts) > 1 else 64
            data = await router.route_call("get_bytes", addr, size, instance_id=iid)
            return _make_resource(uri, {"addr": addr, "size": size, "hex": data})

        elif path.startswith("comment/"):
            addr = path[8:]
            data = await router.route_call("get_comment", addr, instance_id=iid)
            return _make_resource(uri, {"addr": addr, "comment": data})

        elif path == "analysis/status":
            code = 'import ida_auto; result = {"is_busy": ida_auto.auto_is_busy(), "status": ida_auto.auto_get_analysis_status()}'
            data = await router.route_call("py_eval", code, instance_id=iid)
            return _make_resource(uri, data)

        elif path == "analysis/summary":
            meta = await router.route_call("get_metadata", instance_id=iid)
            funcs = await router.route_call("list_functions", 0, 10000, instance_id=iid)
            segs = await router.route_call("get_segments", instance_id=iid)
            strs = await router.route_call("get_strings", instance_id=iid)
            imports = await router.route_call("get_imports", instance_id=iid)
            return _make_resource(uri, {
                "metadata": meta,
                "function_count": len(funcs or []),
                "segment_count": len(segs or []),
                "string_count": len(strs or []),
                "import_count": len(imports or []),
            })

        elif path == "architecture":
            code = '''
import ida_ida
import ida_idp
result = {
    "processor": ida_ida.get_processor_name(),
    "is_64bit": ida_idp.is_64bit(),
    "is_32bit": ida_idp.is_32bit(),
    "is_16bit": ida_idp.is_16bit(),
}
'''
            data = await router.route_call("py_eval", code, instance_id=iid)
            return _make_resource(uri, data)

        elif path == "compiler":
            code = 'import ida_nalt; result = {"compiler": ida_nalt.get_compiler_name(), "abi": ida_nalt.get_abi_name()}'
            data = await router.route_call("py_eval", code, instance_id=iid)
            return _make_resource(uri, data)

        elif path == "version":
            code = 'import ida_ida; result = {"kernel": ida_ida.get_kernel_version(), "ida": ida_ida.get_ida_version()}'
            data = await router.route_call("py_eval", code, instance_id=iid)
            return _make_resource(uri, data)

        elif path == "hashes":
            code = '''
import ida_nalt
md5 = ida_nalt.retrieve_input_file_md5()
sha256 = ida_nalt.retrieve_input_file_sha256()
result = {
    "md5": md5.hex() if md5 else None,
    "sha256": sha256.hex() if sha256 else None,
}
'''
            data = await router.route_call("py_eval", code, instance_id=iid)
            return _make_resource(uri, data)

        elif path == "instances":
            from .api_core import list_instances as li
            data = li()
            return _make_resource(uri, data)

        else:
            return {"uri": uri, "error": f"Unknown resource: {path}"}

    except Exception as e:
        return {"uri": uri, "error": str(e)}


def _make_resource(uri: str, data: Any) -> dict:
    """Create a resource response dict."""
    return {
        "uri": uri,
        "mimeType": "application/json",
        "text": json.dumps(data, indent=2) if not isinstance(data, str) else data,
    }


# Resource URI templates for MCP server registration
RESOURCE_URIS = [
    # Core
    "ida://idb/metadata",
    "ida://idb/segments",
    "ida://idb/entrypoints",
    "ida://architecture",
    "ida://compiler",
    "ida://version",
    "ida://hashes",
    "ida://instances",
    # Analysis
    "ida://analysis/status",
    "ida://analysis/summary",
    # Functions
    "ida://functions",
    "ida://function/{addr}",
    "ida://function/pseudocode/{addr}",
    "ida://function/disassembly/{addr}",
    "ida://function/callers/{addr}",
    "ida://function/callees/{addr}",
    # Instructions
    "ida://instruction/{addr}",
    # Segments
    "ida://segment/{addr}",
    # Memory
    "ida://memory/{addr}/{size}",
    # Xrefs
    "ida://xrefs/from/{addr}",
    "ida://xrefs/to/{addr}",
    # Strings
    "ida://strings",
    # Names
    "ida://names",
    # Types & Structs
    "ida://types",
    "ida://structs",
    "ida://struct/{name}",
    # Imports & Exports
    "ida://import/{name}",
    "ida://export/{name}",
    # Comments
    "ida://comment/{addr}",
    # Problems, Patches, Bookmarks
    "ida://problems",
    "ida://patches",
    "ida://bookmarks",
    # UI State
    "ida://cursor",
    "ida://selection",
]

RESOURCE_DESCRIPTIONS = {
    # Core
    "ida://idb/metadata": "IDB metadata including file path, architecture, bitness, and function count",
    "ida://idb/segments": "All memory segments with start/end addresses, names, sizes, and permissions",
    "ida://idb/entrypoints": "Entry points including main, TLS callbacks with ordinals and addresses",
    "ida://architecture": "Processor architecture information (name, bitness)",
    "ida://compiler": "Compiler and ABI information",
    "ida://version": "IDA Pro kernel version",
    "ida://hashes": "MD5 and SHA256 hashes of the input file",
    "ida://instances": "All registered IDA Pro instances",
    # Analysis
    "ida://analysis/status": "Current auto-analysis status (busy/idle)",
    "ida://analysis/summary": "One-call binary overview with counts of functions, segments, strings, imports",
    # Functions
    "ida://functions": "All functions in the binary",
    "ida://function/{addr}": "Details of a function by address or name",
    "ida://function/pseudocode/{addr}": "Decompiled pseudocode for a function",
    "ida://function/disassembly/{addr}": "Disassembly for a function",
    "ida://function/callers/{addr}": "Functions that call the specified function",
    "ida://function/callees/{addr}": "Functions called by the specified function",
    # Instructions
    "ida://instruction/{addr}": "Instruction details at an address",
    # Segments
    "ida://segment/{addr}": "Segment details at or by name",
    # Memory
    "ida://memory/{addr}/{size}": "Raw bytes from memory as hex string",
    # Xrefs
    "ida://xrefs/from/{addr}": "Cross-references from an address",
    "ida://xrefs/to/{addr}": "Cross-references to an address",
    # Strings
    "ida://strings": "All strings in the binary",
    # Names
    "ida://names": "All named locations in the binary",
    # Types & Structs
    "ida://types": "All registered types in the local type library",
    "ida://structs": "All struct types in the local type library",
    "ida://struct/{name}": "Details of a specific struct type by name",
    # Imports & Exports
    "ida://import/{name}": "Details of a specific import by name",
    "ida://export/{name}": "Details of a specific export by name",
    # Comments
    "ida://comment/{addr}": "Comment at an address",
    # Problems, Patches, Bookmarks
    "ida://problems": "All analysis problems and warnings",
    "ida://patches": "All patches applied to the binary",
    "ida://bookmarks": "All bookmarks in the binary",
    # UI State
    "ida://cursor": "Current cursor position in the disassembly view",
    "ida://selection": "Current selection range in the disassembly view",
}
