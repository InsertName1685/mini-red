"""IDAPython batch script: export bounded static facts and exit IDA.

Run through Invoke-ReIdaHeadless.py, not with the system Python interpreter.
"""
import json
import os

import ida_auto
import ida_pro
import idaapi
import idautils
import idc

output_path = os.environ.get("RE_IDA_OUTPUT")
result = {
    "schema": 1,
    "image_base": None,
    "function_count": 0,
    "functions": [],
    "truncated": False,
    "error": None,
}

try:
    ida_auto.auto_wait()
    functions = list(idautils.Functions())
    result["image_base"] = hex(idaapi.get_imagebase())
    result["function_count"] = len(functions)
    limit = int(os.environ.get("RE_IDA_MAX_FUNCTIONS", "0"))
    result["truncated"] = limit > 0 and len(functions) > limit
    selected = functions[:limit] if limit > 0 else functions
    result["functions"] = [
        {"ea": hex(ea), "name": idc.get_func_name(ea)}
        for ea in selected
    ]
except Exception as exc:  # Preserve the failure in the output before exiting.
    result["error"] = f"{type(exc).__name__}: {exc}"
finally:
    if output_path:
        with open(output_path, "w", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
    ida_pro.qexit(0)
