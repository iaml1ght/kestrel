"""TLS unpinning and Network Security Config instrumentation for Android apps."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

_DEFAULT_NETSEC_CONFIG_XML = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" />
        </trust-anchors>
    </base-config>
</network-security-config>
"""

_UNIVERSAL_UNPIN_JS = """// STRyX / Kestrel Governed Universal Android SSL Unpinning
Java.perform(function() {
    var array_list = Java.use("java.util.ArrayList");
    var ApiClient = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    if (ApiClient) {
        ApiClient.checkTrustedRecursive.implementation = function(a, b, c, d, e, f) {
            var k = array_list.$new();
            return k;
        };
    }
    try {
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', 'java.util.List')
            .implementation = function(str, list) {
                return;
            };
    } catch(err) {}
});
"""


@dataclass(frozen=True)
class TlsUnpinConfig:
    """Artifact bundle for APK TLS unpinning."""

    network_security_config_xml: str
    manifest_application_attr: str
    frida_script: str
    script_sha256: str


def generate_unpin_bundle() -> TlsUnpinConfig:
    """Produce standard Android network security config overlay and verified script."""
    script_sha256 = hashlib.sha256(_UNIVERSAL_UNPIN_JS.encode("utf-8")).hexdigest()
    return TlsUnpinConfig(
        network_security_config_xml=_DEFAULT_NETSEC_CONFIG_XML,
        manifest_application_attr='android:networkSecurityConfig="@xml/network_security_config"',
        frida_script=_UNIVERSAL_UNPIN_JS,
        script_sha256=script_sha256,
    )
