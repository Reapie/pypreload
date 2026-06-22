from __future__ import annotations

import argparse
import importlib.util
import os
import shlex
import subprocess
import sys
import textwrap
from pathlib import Path

from . import HookSpec, clear_hooks, get_hooks
from .types import AbiType


ABI_WORD_CTYPE = "uint64_t"


def _load_hook_file(path: Path) -> None:
    clear_hooks()
    path = path.resolve()
    if str(path.parent) not in sys.path:
        sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location("ldpyload_user_hooks", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load hook file: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["ldpyload_user_hooks"] = module
    spec.loader.exec_module(module)


def _escape_c_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _real_func_typedef(spec: HookSpec) -> str:
    args = ", ".join(_abi_arg_ctype(abi_type) for _, abi_type in spec.args) or "void"
    ret = _abi_return_ctype(spec.ret)
    return f"typedef {ret} (*ldpyload_real_{spec.symbol}_fn)({args});"


def _declare_args(spec: HookSpec) -> str:
    return ", ".join(f"{_abi_arg_ctype(abi_type)} {name}" for name, abi_type in spec.args) or "void"


def _abi_arg_ctype(abi_type: AbiType) -> str:
    if abi_type.is_void:
        raise ValueError("void is not valid as an argument type")
    return ABI_WORD_CTYPE


def _abi_return_ctype(abi_type: AbiType) -> str:
    return "void" if abi_type.is_void else ABI_WORD_CTYPE


def _py_arg_builder(spec: HookSpec) -> str:
    lines = [
        f"    PyObject *py_args = PyTuple_New({len(spec.args)});",
        "    if (py_args == NULL) {",
        "        PyErr_Print();",
        "        goto call_real;",
        "    }",
    ]
    for index, (name, abi_type) in enumerate(spec.args):
        py_obj = f"py_arg_{index}"
        if abi_type.is_cstring:
            lines.extend(
                [
                    f"    const char *cstr_{index} = (const char *)(uintptr_t){name};",
                    f"    PyObject *{py_obj} = cstr_{index} ? PyUnicode_FromString(cstr_{index}) : Py_None;",
                    f"    if (cstr_{index} == NULL) Py_INCREF(Py_None);",
                ]
            )
        elif abi_type.is_pointer_like:
            lines.append(f"    PyObject *{py_obj} = PyLong_FromUnsignedLongLong((unsigned long long)(uintptr_t){name});")
        elif abi_type.is_signed:
            lines.append(f"    PyObject *{py_obj} = PyLong_FromLongLong({_signed_value_expr(name, abi_type)});")
        else:
            lines.append(f"    PyObject *{py_obj} = PyLong_FromUnsignedLongLong({_unsigned_value_expr(name, abi_type)});")
        lines.extend(
            [
                f"    if ({py_obj} == NULL) {{",
                "        PyErr_Print();",
                "        Py_DECREF(py_args);",
                "        goto call_real;",
                "    }",
                f"    PyTuple_SET_ITEM(py_args, {index}, {py_obj});",
            ]
        )
    return "\n".join(lines)


def _arg_override(spec: HookSpec) -> str:
    if not spec.args:
        return ""

    lines = [
        "    PyObject *override_args = PyObject_GetAttrString(action, \"args\");",
        "    if (override_args == NULL) {",
        "        PyErr_Clear();",
        "    } else if (override_args != Py_None) {",
        f"        if (!PyTuple_Check(override_args) || PyTuple_Size(override_args) != {len(spec.args)}) {{",
        f"            PyErr_SetString(PyExc_TypeError, \"hook action args must be a tuple of length {len(spec.args)}\");",
        "            PyErr_Print();",
        "        } else {",
    ]
    for index, (name, abi_type) in enumerate(spec.args):
        item = f"override_{index}"
        lines.append(f"            PyObject *{item} = PyTuple_GET_ITEM(override_args, {index});")
        if abi_type.is_cstring:
            lines.extend(
                [
                    f"            const char *override_text_{index} = {item} == Py_None ? NULL : PyUnicode_AsUTF8({item});",
                    f"            if ({item} != Py_None && override_text_{index} == NULL) {{",
                    "                PyErr_Print();",
                    "            } else {",
                    f"                free(ldpyload_owned_arg_{index});",
                    f"                ldpyload_owned_arg_{index} = override_text_{index} ? strdup(override_text_{index}) : NULL;",
                    f"                if (override_text_{index} != NULL && ldpyload_owned_arg_{index} == NULL) {{",
                    "                    fprintf(stderr, \"ldpyload: failed to duplicate string argument\\n\");",
                    "                } else {",
                    f"                    {name} = ({ABI_WORD_CTYPE})(uintptr_t)ldpyload_owned_arg_{index};",
                    "                }",
                    "            }",
                ]
            )
        elif abi_type.is_pointer_like or abi_type.is_unsigned:
            lines.extend(
                [
                    f"            {name} = ({ABI_WORD_CTYPE})PyLong_AsUnsignedLongLongMask({item});",
                    "            if (PyErr_Occurred()) PyErr_Print();",
                ]
            )
        else:
            lines.extend(
                [
                    f"            {name} = ({ABI_WORD_CTYPE})PyLong_AsLongLong({item});",
                    "            if (PyErr_Occurred()) PyErr_Print();",
                ]
            )
    lines.extend(
        [
        "        }",
        "    }",
        "    Py_XDECREF(override_args);",
        ]
    )
    return "\n".join(lines)


def _return_from_replacement(spec: HookSpec) -> str:
    if spec.ret.is_void:
        return textwrap.dedent(
            f"""
                PyObject *replacement = PyObject_GetAttrString(action, "replacement");
                Py_XDECREF(replacement);
                {_replacement_errno_loader()}
                Py_DECREF(action);
                if (ldpyload_has_gil) PyGILState_Release(ldpyload_gil);
                {_owned_arg_cleanup_stmt(spec)}
                {_replacement_errno_setter()}
                ldpyload_leave_hook();
                return;
            """
        ).rstrip()
    if spec.ret.is_pointer_like or spec.ret.is_cstring or spec.ret.is_unsigned:
        converter = f"({ABI_WORD_CTYPE})PyLong_AsUnsignedLongLongMask(replacement)"
    else:
        converter = f"({ABI_WORD_CTYPE})PyLong_AsLongLong(replacement)"
    return textwrap.dedent(
        f"""
            PyObject *replacement = PyObject_GetAttrString(action, "replacement");
            if (replacement == NULL) {{
                PyErr_Print();
                Py_DECREF(action);
                goto call_real;
            }}
            {ABI_WORD_CTYPE} replaced = {converter};
            if (PyErr_Occurred()) {{
                PyErr_Print();
                Py_DECREF(replacement);
                Py_DECREF(action);
                goto call_real;
            }}
            {_replacement_errno_loader()}
            Py_DECREF(replacement);
            Py_DECREF(action);
            if (ldpyload_has_gil) PyGILState_Release(ldpyload_gil);
            {_owned_arg_cleanup_stmt(spec)}
            {_replacement_errno_setter()}
            ldpyload_leave_hook();
            return replaced;
        """
    ).rstrip()


def _call_real(spec: HookSpec) -> str:
    args = ", ".join(name for name, _ in spec.args)
    if spec.ret.is_void:
        return textwrap.dedent(
            f"""
            call_real:
                if (ldpyload_has_gil) PyGILState_Release(ldpyload_gil);
                real_fn({args});
                {_owned_arg_cleanup_stmt(spec)}
                ldpyload_leave_hook();
                return;
            """
        ).rstrip()
    return textwrap.dedent(
        f"""
        call_real:
            if (ldpyload_has_gil) PyGILState_Release(ldpyload_gil);
            {ABI_WORD_CTYPE} real_result = real_fn({args});
            {_owned_arg_cleanup_stmt(spec)}
            ldpyload_leave_hook();
            return real_result;
        """
    ).rstrip()


def _wrapper(spec: HookSpec) -> str:
    symbol_literal = _escape_c_string(spec.symbol)
    for _, abi_type in spec.args:
        _abi_arg_ctype(abi_type)
    _abi_return_ctype(spec.ret)

    return textwrap.dedent(
        f"""
        {_real_func_typedef(spec)}

        {_abi_return_ctype(spec.ret)} {spec.symbol}({_declare_args(spec)}) {{
        {_indent(_owned_arg_decls(spec), 4)}
            static ldpyload_real_{spec.symbol}_fn real_fn = NULL;
            if (real_fn == NULL) {{
                real_fn = (ldpyload_real_{spec.symbol}_fn)dlsym(RTLD_NEXT, "{symbol_literal}");
                if (real_fn == NULL) {{
                    fprintf(stderr, "ldpyload: failed to resolve real symbol {symbol_literal}: %s\\n", dlerror());
                    {_return_zero(spec)}
                }}
            }}

            if (ldpyload_is_inside_hook()) {{
                {_direct_call_real(spec)}
            }}

            ldpyload_enter_hook();
            int ldpyload_has_gil = 0;
            PyGILState_STATE ldpyload_gil;
            pthread_once(&ldpyload_once, ldpyload_initialize);
            if (!ldpyload_ready || ldpyload_dispatch == NULL) {{
                goto call_real;
            }}
            ldpyload_gil = PyGILState_Ensure();
            ldpyload_has_gil = 1;

        {_indent(_py_arg_builder(spec), 4)}

            PyObject *action = PyObject_CallFunction(ldpyload_dispatch, "sO", "{symbol_literal}", py_args);
            Py_DECREF(py_args);
            if (action == NULL) {{
                PyErr_Print();
                goto call_real;
            }}

            PyObject *should_call_real = PyObject_GetAttrString(action, "should_call_real");
            if (should_call_real == NULL) {{
                PyErr_Print();
                Py_DECREF(action);
                goto call_real;
            }}
            int should_call = PyObject_IsTrue(should_call_real);
            Py_DECREF(should_call_real);
            if (should_call < 0) {{
                PyErr_Print();
                Py_DECREF(action);
                goto call_real;
            }}

            if (should_call) {{
        {_indent(_arg_override(spec), 8)}
                Py_DECREF(action);
                goto call_real;
            }}

        {_indent(_return_from_replacement(spec), 4)}

        {_indent(_call_real(spec), 4)}
        }}
        """
    ).strip()


def _return_zero(spec: HookSpec) -> str:
    if spec.ret.is_void:
        return "return;"
    return "return 0;"


def _direct_call_real(spec: HookSpec) -> str:
    args = ", ".join(name for name, _ in spec.args)
    if spec.ret.is_void:
        return f"real_fn({args});\n        return;"
    return f"return real_fn({args});"


def _owned_arg_decls(spec: HookSpec) -> str:
    lines = []
    for index, (_, abi_type) in enumerate(spec.args):
        if abi_type.is_cstring:
            lines.append(f"char *ldpyload_owned_arg_{index} = NULL;")
    return "\n".join(lines)


def _owned_arg_cleanup_stmt(spec: HookSpec) -> str:
    lines = ["do {"]
    for index, (_, abi_type) in enumerate(spec.args):
        if abi_type.is_cstring:
            lines.append(f"    free(ldpyload_owned_arg_{index});")
    lines.append("} while (0);")
    return "\n".join(lines)


def _replacement_errno_loader() -> str:
    return textwrap.dedent(
        """
        int ldpyload_has_replacement_errno = 0;
        int ldpyload_replacement_errno = 0;
        PyObject *errno_obj = PyObject_GetAttrString(action, "errno");
        if (errno_obj == NULL) {
            PyErr_Clear();
        } else if (errno_obj != Py_None) {
            long errno_value = PyLong_AsLong(errno_obj);
            if (PyErr_Occurred()) {
                PyErr_Print();
            } else {
                ldpyload_replacement_errno = (int)errno_value;
                ldpyload_has_replacement_errno = 1;
            }
        }
        Py_XDECREF(errno_obj);
        """
    ).strip()


def _replacement_errno_setter() -> str:
    return "if (ldpyload_has_replacement_errno) errno = ldpyload_replacement_errno;"


def _signed_value_expr(name: str, abi_type: AbiType) -> str:
    if abi_type.bits == 8:
        return f"(long long)(int8_t)(uint8_t){name}"
    if abi_type.bits == 16:
        return f"(long long)(int16_t)(uint16_t){name}"
    if abi_type.bits == 32:
        return f"(long long)(int32_t)(uint32_t){name}"
    return f"(long long)(int64_t){name}"


def _unsigned_value_expr(name: str, abi_type: AbiType) -> str:
    if abi_type.bits == 8:
        return f"(unsigned long long)((uint8_t){name})"
    if abi_type.bits == 16:
        return f"(unsigned long long)((uint16_t){name})"
    if abi_type.bits == 32:
        return f"(unsigned long long)((uint32_t){name})"
    return f"(unsigned long long){name}"


def _indent(text: str, spaces: int) -> str:
    if not text:
        return ""
    pad = " " * spaces
    return "\n".join(pad + line if line else line for line in text.splitlines())


RUNTIME_TEMPLATE = """\
#define _GNU_SOURCE
{hide_hook_symbols}
#include <Python.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
{restore_hook_symbols}

static pthread_once_t ldpyload_once = PTHREAD_ONCE_INIT;
static PyObject *ldpyload_dispatch = NULL;
static int ldpyload_ready = 0;
static __thread int ldpyload_hook_depth = 0;

static const char *ldpyload_default_hooks = "{hook_path}";
static const char *ldpyload_package_root = "{package_root}";

static int ldpyload_is_inside_hook(void) {{
    return ldpyload_hook_depth > 0;
}}

static void ldpyload_enter_hook(void) {{
    ldpyload_hook_depth++;
}}

static void ldpyload_leave_hook(void) {{
    ldpyload_hook_depth--;
}}

static void ldpyload_initialize(void) {{
    const char *hook_path = getenv("LDPYLOAD_HOOKS");
    if (hook_path == NULL || hook_path[0] == '\\0') {{
        hook_path = ldpyload_default_hooks;
    }}

    int ldpyload_started_python = 0;
    if (!Py_IsInitialized()) {{
        Py_Initialize();
        ldpyload_started_python = 1;
    }}
    if (!Py_IsInitialized()) {{
        fprintf(stderr, "ldpyload: failed to initialize Python\\n");
        return;
    }}

    PyGILState_STATE gil;
    int ldpyload_has_init_gil = 0;
    if (!ldpyload_started_python) {{
        gil = PyGILState_Ensure();
        ldpyload_has_init_gil = 1;
    }}

    PyObject *sys_path = PySys_GetObject("path");
    PyObject *package_root = PyUnicode_FromString(ldpyload_package_root);
    PyObject *hook_dir = NULL;
    if (package_root != NULL && sys_path != NULL) {{
        PyList_Insert(sys_path, 0, package_root);
    }}

    PyObject *ldpyload_module = PyImport_ImportModule("ldpyload");
    if (ldpyload_module == NULL) {{
        PyErr_Print();
        goto done;
    }}

    PyObject *clear_hooks = PyObject_GetAttrString(ldpyload_module, "clear_hooks");
    if (clear_hooks != NULL) {{
        PyObject *clear_result = PyObject_CallNoArgs(clear_hooks);
        Py_XDECREF(clear_result);
        if (clear_result == NULL) PyErr_Print();
    }} else {{
        PyErr_Print();
    }}
    Py_XDECREF(clear_hooks);

    PyObject *os_path = PyImport_ImportModule("os.path");
    if (os_path != NULL) {{
        PyObject *dirname = PyObject_GetAttrString(os_path, "dirname");
        PyObject *path_obj = PyUnicode_FromString(hook_path);
        if (dirname != NULL && path_obj != NULL) {{
            hook_dir = PyObject_CallOneArg(dirname, path_obj);
            if (hook_dir != NULL && sys_path != NULL) {{
                PyList_Insert(sys_path, 0, hook_dir);
            }}
        }}
        Py_XDECREF(path_obj);
        Py_XDECREF(dirname);
    }} else {{
        PyErr_Print();
    }}
    Py_XDECREF(os_path);

    PyObject *importlib_util = PyImport_ImportModule("importlib.util");
    if (importlib_util == NULL) {{
        PyErr_Print();
        goto done;
    }}

    PyObject *spec_from_file = PyObject_GetAttrString(importlib_util, "spec_from_file_location");
    PyObject *module_from_spec = PyObject_GetAttrString(importlib_util, "module_from_spec");
    PyObject *name = PyUnicode_FromString("ldpyload_user_hooks_runtime");
    PyObject *path = PyUnicode_FromString(hook_path);
    PyObject *spec = NULL;
    PyObject *module = NULL;
    PyObject *loader = NULL;
    PyObject *exec_module = NULL;
    PyObject *exec_result = NULL;

    if (spec_from_file == NULL || module_from_spec == NULL || name == NULL || path == NULL) {{
        PyErr_Print();
        goto import_done;
    }}

    spec = PyObject_CallFunctionObjArgs(spec_from_file, name, path, NULL);
    if (spec == NULL) {{
        PyErr_Print();
        goto import_done;
    }}

    module = PyObject_CallOneArg(module_from_spec, spec);
    if (module == NULL) {{
        PyErr_Print();
        goto import_done;
    }}

    loader = PyObject_GetAttrString(spec, "loader");
    exec_module = loader ? PyObject_GetAttrString(loader, "exec_module") : NULL;
    if (exec_module == NULL) {{
        PyErr_Print();
        goto import_done;
    }}

    exec_result = PyObject_CallOneArg(exec_module, module);
    if (exec_result == NULL) {{
        PyErr_Print();
        goto import_done;
    }}

    ldpyload_dispatch = PyObject_GetAttrString(ldpyload_module, "_runtime_dispatch");
    if (ldpyload_dispatch == NULL) {{
        PyErr_Print();
        goto import_done;
    }}

    ldpyload_ready = 1;

import_done:
    Py_XDECREF(exec_result);
    Py_XDECREF(exec_module);
    Py_XDECREF(loader);
    Py_XDECREF(module);
    Py_XDECREF(spec);
    Py_XDECREF(path);
    Py_XDECREF(name);
    Py_XDECREF(module_from_spec);
    Py_XDECREF(spec_from_file);
    Py_XDECREF(importlib_util);

done:
    Py_XDECREF(hook_dir);
    Py_XDECREF(package_root);
    Py_XDECREF(ldpyload_module);
    if (ldpyload_has_init_gil) {{
        PyGILState_Release(gil);
    }} else {{
        PyEval_SaveThread();
    }}
}}

{wrappers}
"""


def generate_c(hook_file: Path, package_root: Path, specs: tuple[HookSpec, ...]) -> str:
    if not specs:
        raise ValueError("no hooks registered")

    wrappers = "\n\n".join(_wrapper(spec) for spec in specs)
    return RUNTIME_TEMPLATE.format(
        hide_hook_symbols=_hide_hook_symbols(specs),
        hook_path=_escape_c_string(str(hook_file.resolve())),
        package_root=_escape_c_string(str(package_root.resolve())),
        restore_hook_symbols=_restore_hook_symbols(specs),
        wrappers=wrappers,
    )


def _is_c_identifier(value: str) -> bool:
    return bool(value) and (value[0].isalpha() or value[0] == "_") and all(ch.isalnum() or ch == "_" for ch in value)


def _hide_hook_symbols(specs: tuple[HookSpec, ...]) -> str:
    lines = []
    for spec in specs:
        if _is_c_identifier(spec.symbol):
            lines.append(f"#define {spec.symbol} ldpyload_hidden_decl_{spec.symbol}")
    return "\n".join(lines)


def _restore_hook_symbols(specs: tuple[HookSpec, ...]) -> str:
    lines = []
    for spec in specs:
        if _is_c_identifier(spec.symbol):
            lines.append(f"#undef {spec.symbol}")
    return "\n".join(lines)


def _run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True)


def _python_config(args: list[str]) -> list[str]:
    completed = subprocess.run(["python3-config", *args], check=True, text=True, stdout=subprocess.PIPE)
    return shlex.split(completed.stdout)


def build_shared_object(hook_file: Path, output: Path, *, keep_c: bool = False) -> Path:
    package_root = Path(__file__).resolve().parent.parent
    try:
        _load_hook_file(hook_file)
        specs = get_hooks()
        source = generate_c(hook_file, package_root, specs)
    finally:
        clear_hooks()

    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    source_path = output.with_suffix(".c")
    source_path.write_text(source, encoding="utf-8")

    cmd = [
        "cc",
        "-shared",
        "-fPIC",
        "-fno-builtin",
        "-Wall",
        "-Wextra",
        "-O2",
        "-o",
        str(output),
        str(source_path),
        *_python_config(["--includes"]),
        *_python_config(["--ldflags", "--embed"]),
    ]
    _run(cmd)
    if not keep_c:
        source_path.unlink(missing_ok=True)
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hooks", type=Path, help="Python file containing @hook declarations")
    parser.add_argument("-o", "--output", type=Path, default=Path("build/ldpyload_hooks.so"))
    parser.add_argument("--keep-c", action="store_true", help="keep generated C next to the shared object")
    args = parser.parse_args(argv)

    try:
        output = build_shared_object(args.hooks, args.output, keep_c=args.keep_c)
    except Exception as exc:
        print(f"ldpyload: {exc}", file=sys.stderr)
        return 1

    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
