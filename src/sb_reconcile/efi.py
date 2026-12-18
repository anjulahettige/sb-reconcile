"""UEFI 2.11 signature list decoding and TCG variable event measurements."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from hashlib import sha256
from uuid import UUID

from .errors import InputError

GLOBAL = UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c").bytes_le
SECURITY = UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f").bytes_le
NAMESPACES = {"PK": GLOBAL, "KEK": GLOBAL, "db": SECURITY, "dbx": SECURITY, "dbt": SECURITY}
MUTABLE = ("KEK", "db", "dbx")
SHA256 = UUID("c1c41626-504c-4092-aca9-41f936934328").bytes_le
X509 = UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072").bytes_le
PKCS7 = UUID("4aafd29d-68df-49ee-8aa9-347d375665a7").bytes_le
LIST = struct.Struct("<16sIII")
AUTH = struct.Struct("<16sIHH16s")
MAX_BYTES = 2 * 1024 * 1024
MAX_LISTS = 2048
MAX_ENTRIES = 32768


@dataclass(frozen=True, slots=True)
class Group:
    """One ordered signature list. Entries include their owner GUID."""

    kind: bytes
    header: bytes
    width: int
    records: tuple[bytes, ...]

    def encode(self, records: tuple[bytes, ...] | None = None) -> bytes:
        items = self.records if records is None else records
        size = LIST.size + len(self.header) + self.width * len(items)
        return (
            LIST.pack(self.kind, size, len(self.header), self.width) + self.header + b"".join(items)
        )

    @property
    def label(self) -> str:
        return {SHA256: "sha256", X509: "x509"}.get(self.kind, "other")


@dataclass(frozen=True, slots=True)
class Database:
    raw: bytes
    groups: tuple[Group, ...]

    @property
    def counts(self) -> tuple[int, ...]:
        return tuple(len(group.records) for group in self.groups)

    def certificates(self) -> tuple[bytes, ...]:
        return tuple(
            rec[16:] for group in self.groups if group.kind == X509 for rec in group.records
        )

    def supported(self) -> None:
        if any(g.kind not in (SHA256, X509) or not g.records for g in self.groups):
            raise InputError(
                "unsupported_list", "Modeling requires nonempty SHA-256 or X.509 lists."
            )


def decode(raw: bytes) -> Database:
    """Validate the entire stream before using any entry or attacker-supplied stride."""
    if not raw or len(raw) > MAX_BYTES:
        raise InputError("database_size", "Expected a nonempty signature database up to 2 MiB.")
    offset = total = 0
    groups: list[Group] = []
    while offset < len(raw):
        if len(raw) - offset < LIST.size:
            raise InputError("list_header", "Truncated signature list header.")
        kind, size, extra, width = LIST.unpack_from(raw, offset)
        payload = size - LIST.size - extra
        end = offset + size
        if payload < 0 or end > len(raw) or width <= 16 or payload % width:
            raise InputError(
                "list_bounds", "Invalid signature list length, header or record width."
            )
        if (kind == SHA256 and (extra or width != 48)) or (kind == X509 and extra):
            raise InputError("list_type", "Invalid SHA-256 or X.509 list layout.")
        total += payload // width
        if total > MAX_ENTRIES or len(groups) >= MAX_LISTS:
            raise InputError(
                "list_limit", "Signature database exceeds the supported entry or list limit."
            )
        begin = offset + LIST.size + extra
        records = tuple(raw[i : i + width] for i in range(begin, end, width))
        groups.append(Group(kind, raw[offset + LIST.size : begin], width, records))
        offset = end
    return Database(raw, tuple(groups))


def event_hash(variable: str, raw: bytes) -> str:
    """Hash one UEFI_VARIABLE_DATA event, without extending or predicting a PCR."""
    label = variable.encode("utf-16-le")
    sizes = struct.pack("<QQ", len(label) // 2, len(raw))
    digest = sha256(NAMESPACES[variable] + sizes + label)
    digest.update(raw)
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class Envelope:
    stamp: bytes
    signature: bytes
    database: Database

    def signed_data(self, variable: str) -> bytes:
        # NV | BS | RT | TIME_BASED_AUTHENTICATED_WRITE_ACCESS | APPEND_WRITE
        return (
            variable.encode("utf-16-le")
            + NAMESPACES[variable]
            + struct.pack("<I", 0x67)
            + self.stamp
            + self.database.raw
        )


def split_update(raw: bytes) -> Envelope:
    """Decode an EFI_VARIABLE_AUTHENTICATION_2 envelope, without assuming trust."""
    if not AUTH.size < len(raw) <= MAX_BYTES:
        raise InputError(
            "auth_size", "Expected a time-based authenticated UEFI update up to 2 MiB."
        )
    stamp, length, revision, cert_type, guid = AUTH.unpack_from(raw)
    end = 16 + length
    if (revision, cert_type, guid) != (0x200, 0xEF1, PKCS7) or not AUTH.size < end < len(raw):
        raise InputError("auth_header", "Expected an Auth2 PKCS#7 header and a nonempty payload.")
    if any(stamp[7:]):
        raise InputError("auth_time", "Reserved EFI timestamp fields must be zero.")
    database = decode(raw[end:])
    database.supported()
    return Envelope(stamp, raw[AUTH.size : end], database)
