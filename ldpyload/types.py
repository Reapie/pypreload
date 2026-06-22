from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AbiType:
    name: str
    bits: int | None
    signed: bool = False
    kind: str = "int"
    element: "AbiType | None" = None
    length: int | str | None = None

    @property
    def is_void(self) -> bool:
        return self.kind == "void"

    @property
    def is_signed(self) -> bool:
        return self.kind == "int" and self.signed

    @property
    def is_unsigned(self) -> bool:
        return self.kind == "int" and not self.signed

    @property
    def is_pointer_like(self) -> bool:
        return self.kind in {"ptr", "array"}

    @property
    def is_cstring(self) -> bool:
        return self.kind == "cstring"

    def __str__(self) -> str:
        return self.name


void = AbiType("void", None, kind="void")

u8 = AbiType("u8", 8)
u16 = AbiType("u16", 16)
u32 = AbiType("u32", 32)
u64 = AbiType("u64", 64)

i8 = AbiType("i8", 8, signed=True)
i16 = AbiType("i16", 16, signed=True)
i32 = AbiType("i32", 32, signed=True)
i64 = AbiType("i64", 64, signed=True)

ptr = AbiType("ptr", 64, kind="ptr")
cstring = AbiType("cstring", 64, kind="cstring")


def array(element: Any = u8, length: int | str | None = None) -> AbiType:
    item = coerce_type(element)
    return AbiType(f"array[{item.name}]", 64, kind="array", element=item, length=length)


_ALIASES = {
    "void": void,
    "u8": u8,
    "uint8": u8,
    "uint8_t": u8,
    "byte": u8,
    "u16": u16,
    "uint16": u16,
    "uint16_t": u16,
    "u32": u32,
    "uint32": u32,
    "uint32_t": u32,
    "unsigned int": u32,
    "mode_t": u32,
    "uid_t": u32,
    "gid_t": u32,
    "u64": u64,
    "uint64": u64,
    "uint64_t": u64,
    "unsigned long": u64,
    "unsigned long long": u64,
    "size_t": u64,
    "uintptr_t": u64,
    "i8": i8,
    "int8": i8,
    "int8_t": i8,
    "char": i8,
    "i16": i16,
    "int16": i16,
    "int16_t": i16,
    "short": i16,
    "i32": i32,
    "int32": i32,
    "int32_t": i32,
    "int": i32,
    "pid_t": i32,
    "i64": i64,
    "int64": i64,
    "int64_t": i64,
    "long": i64,
    "long long": i64,
    "ssize_t": i64,
    "ptr": ptr,
    "pointer": ptr,
    "void *": ptr,
    "const void *": ptr,
    "char *": cstring,
    "const char *": cstring,
}


def coerce_type(value: Any) -> AbiType:
    if isinstance(value, AbiType):
        return value
    if isinstance(value, str):
        normalized = _normalize_name(value)
        if normalized in _ALIASES:
            return _ALIASES[normalized]
        if normalized.endswith(" *"):
            return ptr
    raise ValueError(f"unsupported ABI type: {value!r}")


def _normalize_name(value: str) -> str:
    return " ".join(value.strip().replace("*", " * ").split()).replace(" *", " *")
