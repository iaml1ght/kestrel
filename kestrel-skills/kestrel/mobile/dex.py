"""Read one class out of a very large APK.

``jadx --single-class <apk>`` still loads every dex in the archive, so on a 149 MB
app it needs several GB of heap: on an 11 GB laptop it was killed after 3½ minutes
without producing a file. The same class decompiles in ~2.5 seconds once the dex
that *contains* it is extracted first, because jadx then only has to load ~9 MB
instead of 149 MB.

The dex is chosen from the class's type descriptor ``L<package>/<Class>;``, which is
what the dex string table stores. The manifest name is not always the class's real
package — Box declares ``com.box.android.activities.SharedLinkInterceptorActivity``
but the type lives in ``...activities.urlsinterceptor`` — so a simple-name match can
pick a dex that merely *mentions* the class and jadx then reports "class not found".
Descriptors are matched exactly, and an ambiguous result is refused, not guessed.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
import zipfile
from pathlib import Path

_SAFE_PACKAGE = re.compile(r"^[A-Za-z_][\w.]*$")


class DexLookupError(RuntimeError):
    """The class could not be located or decompiled, with the reason attached."""


def class_descriptor(package: str, class_name: str) -> bytes:
    """``com.example`` + ``Foo`` -> ``Lcom/example/Foo;`` as dex bytes."""
    if not _SAFE_PACKAGE.match(package) or not _SAFE_PACKAGE.match(class_name):
        raise DexLookupError(f"not a valid class name: {package!r} / {class_name!r}")
    return f"L{package.replace('.', '/')}/{class_name};".encode()


def _dex_entries(apk: Path) -> list[str]:
    with zipfile.ZipFile(apk) as archive:
        return sorted(
            name
            for name in archive.namelist()
            if name.startswith("classes") and name.endswith(".dex")
        )


def _declaring_dex(apk: Path, fqn: str) -> str:
    """The dex that declares ``fqn`` (exact descriptor, never a simple name)."""
    descriptor = b"L" + fqn.replace(".", "/").encode() + b";"
    with zipfile.ZipFile(apk) as archive:
        for name in _dex_entries(apk):
            if descriptor in archive.read(name):
                return name
    raise DexLookupError(f"{fqn} is not declared in any dex of {apk.name}")


def resolve_class(apk: Path, package: str, class_name: str) -> tuple[str, str]:
    """``(dex_entry, fully_qualified_name)`` for a class, wherever it actually lives."""
    expected = class_descriptor(package, class_name)
    simple = class_name.encode()
    pattern = re.compile(rb"L[\w/$]*/" + re.escape(simple) + rb";")
    candidates: set[bytes] = set()
    with zipfile.ZipFile(apk) as archive:
        for name in _dex_entries(apk):
            data = archive.read(name)
            if expected in data:
                return name, f"{package}.{class_name}"
            candidates.update(pattern.findall(data))
    if not candidates:
        raise DexLookupError(f"{package}.{class_name} is not in any dex of {apk.name}")
    named = sorted(candidate.decode()[1:-1].replace("/", ".") for candidate in candidates)
    if len(named) > 1:
        raise DexLookupError(
            f"{package}.{class_name} is ambiguous; candidates: {', '.join(named[:5])}"
        )
    fqn = named[0]
    return _declaring_dex(apk, fqn), fqn


def find_class_dex(apk: Path, package: str, class_name: str) -> str:
    """Name of the ``classesN.dex`` entry that declares the class."""
    return resolve_class(apk, package, class_name)[0]


def extract_dex(apk: Path, entry: str, out_dir: Path) -> Path:
    """Write one dex entry to disk and return its path."""
    target = out_dir / Path(entry).name
    with zipfile.ZipFile(apk) as archive:
        target.write_bytes(archive.read(entry))
    return target


def decompile_class(
    apk: Path,
    package: str,
    class_name: str,
    *,
    decompiler: str | None = None,
    heap: str = "1200m",
    timeout: float = 150.0,
) -> tuple[str, str]:
    """Decompile one class. Returns ``(source, how)`` with a human-readable ``how``.

    ``heap`` is deliberately modest: extracting the dex first is what makes a small
    heap suffice, so a failure here means the class itself is huge, not that the
    machine needs more RAM.
    """
    from kestrel.mobile.reachability import decompiler_env, find_decompiler  # noqa: PLC0415

    binary = decompiler or find_decompiler()
    if not binary:
        raise DexLookupError("no decompiler available: install jadx or set KESTREL_DECOMPILER")

    entry, fqn = resolve_class(apk, package, class_name)
    workdir = Path(tempfile.mkdtemp(prefix="stryx-dex-"))
    dex = extract_dex(apk, entry, workdir)
    output = workdir / f"{fqn.rsplit('.', 1)[-1]}.java"
    command = [
        binary,
        "--single-class",
        fqn,
        "--single-class-output",
        str(output),
        "--no-res",
        "--threads-count",
        "2",
        str(dex),
    ]
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, operator-supplied binary
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=decompiler_env(heap),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DexLookupError(f"decompiler failed: {type(exc).__name__}: {exc}") from exc
    if not output.is_file():
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise DexLookupError(
            f"jadx produced no source for {fqn}: {(detail[-1] if detail else 'no output')[:200]}"
        )
    how = f"{fqn} from {entry} ({dex.stat().st_size // 1024} KB)"
    return output.read_text("utf-8", errors="replace"), how
