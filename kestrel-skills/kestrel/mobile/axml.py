"""Android binary XML (AXML) reader — stdlib only.

An installed APK stores ``AndroidManifest.xml`` (and every ``res/xml/*.xml``)
compiled into Android's binary XML format, not text. Anything that reads the
manifest as a string therefore sees a string pool, not elements: the previous
implementation fell back to scraping that pool, which silently produced an empty
exported-component list for every real-world APK. Exported components are the
highest-value Android finding class (``am start`` / ``am broadcast`` from a
foreign app), so the manifest has to be parsed properly.

This module implements the subset of the format that a manifest uses:

* ``RES_XML_TYPE`` container with the string pool and resource map
* start/end element, namespace, and CDATA chunks
* UTF-8 and UTF-16 string pools, including both length encodings
* typed attribute values (string, int, hex, boolean, reference)

Plain-text XML is accepted too, so a unit-test fixture or an already-decoded
manifest parses through the same API. Attribute keys are returned without their
namespace prefix (``exported``, not ``{...}exported``) because manifest logic
only ever cares about the ``android`` namespace; :attr:`AxmlNode.attr_ns`
keeps the full key when a caller needs to tell them apart.
"""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterator


ANDROID_NS = "http://schemas.android.com/apk/res/android"

_RES_STRING_POOL_TYPE = 0x0001
_RES_XML_TYPE = 0x0003
_RES_XML_START_NAMESPACE_TYPE = 0x0100
_RES_XML_END_NAMESPACE_TYPE = 0x0101
_RES_XML_START_ELEMENT_TYPE = 0x0102
_RES_XML_END_ELEMENT_TYPE = 0x0103
_RES_XML_CDATA_TYPE = 0x0104
_RES_XML_RESOURCE_MAP_TYPE = 0x0180

_TYPE_REFERENCE = 0x01
_TYPE_STRING = 0x03
_TYPE_FLOAT = 0x04
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12

_NO_ENTRY = 0xFFFFFFFF
_UTF8_FLAG = 0x100


class AxmlError(ValueError):
    """Raised when a buffer is neither AXML nor parseable XML."""


@dataclass
class AxmlNode:
    """One element of a manifest tree."""

    tag: str
    attrs: dict[str, Any] = field(default_factory=dict)
    children: list[AxmlNode] = field(default_factory=list)
    line: int = 0
    attr_ns: dict[str, str] = field(default_factory=dict)

    def find_all(self, tag: str) -> Iterator[AxmlNode]:
        """Yield every descendant (and self) with ``tag``, depth-first."""
        if self.tag == tag:
            yield self
        for child in self.children:
            yield from child.find_all(tag)

    def find(self, tag: str) -> AxmlNode | None:
        return next(self.find_all(tag), None)

    def android(self, name: str, default: Any = None) -> Any:
        """Return an ``android:`` attribute, ignoring other namespaces."""
        ns = self.attr_ns.get(name)
        if ns and ns != ANDROID_NS:
            return default
        return self.attrs.get(name, default)

    def text_value(self, name: str, default: Any = None) -> Any:
        return self.attrs.get(name, default)


def _read_u8_len(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        raise AxmlError("string pool: length byte out of range")
    first = data[pos]
    if first & 0x80:
        if pos + 1 >= len(data):
            raise AxmlError("string pool: truncated u8 length")
        return ((first & 0x7F) << 8) | data[pos + 1], pos + 2
    return first, pos + 1


def _read_u16_len(data: bytes, pos: int) -> tuple[int, int]:
    if pos + 2 > len(data):
        raise AxmlError("string pool: truncated u16 length")
    (first,) = struct.unpack_from("<H", data, pos)
    if first & 0x8000:
        if pos + 4 > len(data):
            raise AxmlError("string pool: truncated extended u16 length")
        (second,) = struct.unpack_from("<H", data, pos + 2)
        return ((first & 0x7FFF) << 16) | second, pos + 4
    return first, pos + 2


def _parse_string_pool(data: bytes, base: int, header_size: int, chunk_size: int) -> list[str]:
    end = min(base + chunk_size, len(data))
    count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, base + 8
    )
    utf8 = bool(flags & _UTF8_FLAG)
    offsets_at = base + header_size
    data_at = base + strings_start
    strings: list[str] = []
    for index in range(count):
        offset_at = offsets_at + index * 4
        if offset_at + 4 > end:
            break
        (string_offset,) = struct.unpack_from("<I", data, offset_at)
        pos = data_at + string_offset
        if pos >= end:
            strings.append("")
            continue
        try:
            if utf8:
                _utf16_len, pos = _read_u8_len(data, pos)
                byte_len, pos = _read_u8_len(data, pos)
                strings.append(data[pos : pos + byte_len].decode("utf-8", "replace"))
            else:
                char_len, pos = _read_u16_len(data, pos)
                strings.append(data[pos : pos + char_len * 2].decode("utf-16-le", "replace"))
        except (AxmlError, UnicodeDecodeError):
            strings.append("")
    return strings


def _resolve_value(raw_index: int, data_type: int, value: int, strings: list[str]) -> Any:
    """Decode one typed attribute value into a Python scalar."""
    if data_type == _TYPE_STRING:
        resolved: Any = strings[value] if 0 <= value < len(strings) else ""
    elif data_type == _TYPE_INT_BOOLEAN:
        resolved = value != 0
    elif data_type in (_TYPE_INT_DEC, _TYPE_INT_HEX):
        resolved = value
    elif data_type == _TYPE_FLOAT:
        resolved = struct.unpack("<f", struct.pack("<I", value))[0]
    elif data_type == _TYPE_REFERENCE:
        resolved = f"@{value:#010x}"
    elif raw_index != _NO_ENTRY and 0 <= raw_index < len(strings):
        resolved = strings[raw_index]
    else:
        resolved = ""
    return resolved


def _parse_start_element(data: bytes, base: int, header_size: int, strings: list[str]) -> AxmlNode:
    (line,) = struct.unpack_from("<I", data, base + 8)
    elem_at = base + header_size
    (
        _ns_index,
        name_index,
        attribute_start,
        _attribute_size,
        attribute_count,
        _id_index,
        _class_index,
        _style_index,
    ) = struct.unpack_from("<IIHHHHHH", data, elem_at)

    node = AxmlNode(tag=strings[name_index] if name_index < len(strings) else "", line=line)
    attrs_at = elem_at + attribute_start
    for index in range(attribute_count):
        pos = attrs_at + index * 20
        if pos + 20 > len(data):
            break
        a_ns, a_name, a_raw, _size, _res0, a_type, a_data = struct.unpack_from(
            "<IIIHBBI", data, pos
        )
        name = strings[a_name] if 0 <= a_name < len(strings) else ""
        if not name:
            continue
        node.attrs[name] = _resolve_value(a_raw, a_type, a_data, strings)
        node.attr_ns[name] = strings[a_ns] if 0 <= a_ns < len(strings) else ""
    return node


def _looks_binary(data: bytes) -> bool:
    return len(data) >= 8 and struct.unpack_from("<H", data, 0)[0] == _RES_XML_TYPE


def parse_axml(data: bytes) -> list[AxmlNode]:
    """Parse a binary XML buffer into a list of top-level nodes."""
    if not _looks_binary(data):
        raise AxmlError("buffer is not Android binary XML")
    _type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    end = min(total_size or len(data), len(data))
    pos = header_size
    strings: list[str] = []
    roots: list[AxmlNode] = []
    stack: list[AxmlNode] = []
    while pos + 8 <= end:
        ctype, chunk_header, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > end:
            break
        if ctype == _RES_STRING_POOL_TYPE:
            strings = _parse_string_pool(data, pos, chunk_header, chunk_size)
        elif ctype == _RES_XML_START_ELEMENT_TYPE:
            try:
                node = _parse_start_element(data, pos, chunk_header, strings)
            except struct.error as exc:  # pragma: no cover - corrupt input
                raise AxmlError(f"truncated start element: {exc}") from exc
            if stack:
                stack[-1].children.append(node)
            else:
                roots.append(node)
            stack.append(node)
        elif ctype == _RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()
        elif ctype in (
            _RES_XML_START_NAMESPACE_TYPE,
            _RES_XML_END_NAMESPACE_TYPE,
            _RES_XML_CDATA_TYPE,
            _RES_XML_RESOURCE_MAP_TYPE,
        ):
            pass
        pos += chunk_size
    if not roots:
        raise AxmlError("no XML elements found")
    return roots


def _coerce(text: str) -> Any:
    lowered = text.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if text.isdigit():
        return int(text)
    return text


def _from_etree(elem: ET.Element, line: int = 0) -> AxmlNode:
    node = AxmlNode(tag=elem.tag.split("}")[-1], line=line)
    for key, raw in elem.attrib.items():
        if key.startswith("{"):
            ns, _, local = key[1:].partition("}")
        else:
            ns, local = "", key
        node.attrs[local] = _coerce(raw)
        node.attr_ns[local] = ns
    for child in elem:
        node.children.append(_from_etree(child))
    return node


def parse_manifest_bytes(data: bytes) -> list[AxmlNode]:
    """Parse manifest bytes, binary AXML or plain XML, into a node list."""
    stripped = data.lstrip()
    if _looks_binary(data):
        return parse_axml(data)
    if stripped.startswith(b"<"):
        try:
            root = ET.fromstring(data)  # noqa: S314 - local file, no external entities
        except ET.ParseError as exc:
            raise AxmlError(f"malformed manifest XML: {exc}") from exc
        return [_from_etree(root)]
    raise AxmlError("buffer is neither binary AXML nor XML text")


def parse_manifest_file(data: bytes) -> AxmlNode | None:
    """Return the ``<manifest>`` element, or ``None`` when the buffer is unusable."""
    try:
        for node in parse_manifest_bytes(data):
            if node.tag == "manifest":
                return node
    except AxmlError:
        return None
    return None
