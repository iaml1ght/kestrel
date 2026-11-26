"""Governed Frida script harness for Android dynamic analysis (Milestone M3).

All dynamic instrumentation scripts must pass SHA-256 integrity verification
against the approved script catalog before injection into target apps.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

_SSL_UNPIN_CODE = """Java.perform(function() {
    try {
        var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        TrustManagerImpl.checkTrustedRecursive.implementation = function() {
            var ArrayList = Java.use("java.util.ArrayList");
            return ArrayList.$new();
        };
    } catch(e) {}
    try {
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', 'java.util.List')
            .implementation = function() {};
    } catch(e) {}
});"""

_ROOT_BYPASS_CODE = """Java.perform(function() {
    var RootPackages = [
        "com.noshufou.android.su", "com.thirdparty.superuser", "eu.chainfire.supersu",
        "com.koushikdutta.superuser", "com.topjohnwu.magisk"
    ];
    var PackageManager = Java.use("android.app.ApplicationPackageManager");
    PackageManager.getPackageInfo.overload('java.lang.String', 'int')
        .implementation = function(pkg, flags) {
            if (RootPackages.indexOf(pkg) >= 0) {
                var NameNotFoundException = Java.use(
                    "android.content.pm.PackageManager$NameNotFoundException"
                );
                throw NameNotFoundException.$new(pkg);
            }
            return this.getPackageInfo(pkg, flags);
        };
});"""

_CRYPTO_AUDIT_CODE = """Java.perform(function() {
    var Cipher = Java.use("javax.crypto.Cipher");
    Cipher.init.overload('int', 'java.security.Key').implementation = function(opmode, key) {
        console.log("[STRyX Crypto] Cipher.init opmode=" + opmode + " alg=" + key.getAlgorithm());
        return this.init(opmode, key);
    };
});"""

_SCRIPTS: dict[str, str] = {
    "ssl_unpin": _SSL_UNPIN_CODE,
    "root_bypass": _ROOT_BYPASS_CODE,
    "crypto_audit": _CRYPTO_AUDIT_CODE,
}


@dataclass(frozen=True)
class FridaScriptTemplate:
    """A governed instrumentation script with immutable integrity hash."""

    name: str
    script: str
    sha256: str


class FridaHarness:
    """Manages allowed dynamic instrumentation templates for Android applications."""

    def __init__(self, allowed_catalog: dict[str, str] | None = None) -> None:
        self._catalog = dict(allowed_catalog or _SCRIPTS)
        self._hashes = {
            name: hashlib.sha256(src.encode("utf-8")).hexdigest()
            for name, src in self._catalog.items()
        }

    def get_template(self, name: str) -> FridaScriptTemplate:
        if name not in self._catalog:
            av = sorted(self._catalog)
            raise KeyError(f"Frida script {name!r} not in approved catalog. Available: {av}")
        src = self._catalog[name]
        return FridaScriptTemplate(name=name, script=src, sha256=self._hashes[name])

    def verify_script(self, script_code: str) -> bool:
        digest = hashlib.sha256(script_code.strip().encode("utf-8")).hexdigest()
        return any(digest == h for h in self._hashes.values())

    def list_available(self) -> list[str]:
        return sorted(self._catalog)
