# SPDX-License-Identifier: CC0-1.0
# See LICENSE in this directory and https://www.iana.org/help/licensing-terms.

from dataclasses import dataclass
from functools import cached_property
from typing import Literal as L


@dataclass
class TLSSignatureScheme:
    name: str
    iana_recommendation: L["D", "N", "Y"]
    pqc_safety: L["no", "hybrid", "pure"] = "no"
    pqc_state: L["current", "obsolete", "draft"] | None = None

    @cached_property
    def safe(self) -> tuple[L[True], str] | tuple[L[False], None]:
        if self.iana_recommendation == "D":
            return False, None

        if self.pqc_safety == "no":
            return False, None

        # Should never occur
        if self.pqc_state is None:
            raise AssertionError("Unexpected PCQ state value: null")
        return True, self.pqc_state


T = TLSSignatureScheme

# From https://www.iana.org/assignments/tls-parameters#tls-signaturescheme
# Retrieved on 2026-12-05
TLS_SIGNATURE_SCHEMES = {
    0x0201: T(
        name="rsa_pkcs1_sha1",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0203: T(
        name="ecdsa_sha1",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0401: T(
        name="rsa_pkcs1_sha256",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0403: T(
        name="ecdsa_secp256r1_sha256",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0420: T(
        name="rsa_pkcs1_sha256_legacy",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0501: T(
        name="rsa_pkcs1_sha384",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0503: T(
        name="ecdsa_secp384r1_sha384",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0520: T(
        name="rsa_pkcs1_sha384_legacy",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0601: T(
        name="rsa_pkcs1_sha512",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0603: T(
        name="ecdsa_secp521r1_sha512",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0620: T(
        name="rsa_pkcs1_sha512_legacy",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0704: T(
        name="eccsi_sha256",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0705: T(
        name="iso_ibs1",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0706: T(
        name="iso_ibs2",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0707: T(
        name="iso_chinese_ibs",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0708: T(
        name="sm2sig_sm3",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0709: T(
        name="gostr34102012_256a",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x070A: T(
        name="gostr34102012_256b",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x070B: T(
        name="gostr34102012_256c",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x070C: T(
        name="gostr34102012_256d",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x070D: T(
        name="gostr34102012_512a",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x070E: T(
        name="gostr34102012_512b",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x070F: T(
        name="gostr34102012_512c",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0710: T(
        name="bign-with-hbelt",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0711: T(
        name="bign-with-bash384",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0712: T(
        name="bign-with-bash512",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0804: T(
        name="rsa_pss_rsae_sha256",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0805: T(
        name="rsa_pss_rsae_sha384",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0806: T(
        name="rsa_pss_rsae_sha512",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0807: T(
        name="ed25519",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0808: T(
        name="ed448",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0809: T(
        name="rsa_pss_pss_sha256",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x080A: T(
        name="rsa_pss_pss_sha384",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x080B: T(
        name="rsa_pss_pss_sha512",
        iana_recommendation="Y",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x081A: T(
        name="ecdsa_brainpoolP256r1tls13_sha256",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x081B: T(
        name="ecdsa_brainpoolP384r1tls13_sha384",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x081C: T(
        name="ecdsa_brainpoolP512r1tls13_sha512",
        iana_recommendation="N",
        pqc_safety="no",
        pqc_state=None,
    ),
    0x0904: T(
        name="mldsa44",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 204 https://datatracker.ietf.org/doc/html/draft-ietf-tls-mldsa-06/
    ),
    0x0905: T(
        name="mldsa65",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 204 https://datatracker.ietf.org/doc/html/draft-ietf-tls-mldsa-06/
    ),
    0x0906: T(
        name="mldsa87",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 204 https://datatracker.ietf.org/doc/html/draft-ietf-tls-mldsa-06/
    ),
    0x0911: T(
        name="slhdsa_sha2_128s",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 205 https://datatracker.ietf.org/doc/html/draft-reddy-tls-slhdsa-01/
    ),
    0x0912: T(
        name="slhdsa_sha2_128f",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 205 https://datatracker.ietf.org/doc/html/draft-reddy-tls-slhdsa-01/
    ),
    0x0913: T(
        name="slhdsa_sha2_192s",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 205 https://datatracker.ietf.org/doc/html/draft-reddy-tls-slhdsa-01/
    ),
    0x0914: T(
        name="slhdsa_sha2_192f",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 205 https://datatracker.ietf.org/doc/html/draft-reddy-tls-slhdsa-01/
    ),
    0x0915: T(
        name="slhdsa_sha2_256s",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 205 https://datatracker.ietf.org/doc/html/draft-reddy-tls-slhdsa-01/
    ),
    0x0916: T(
        name="slhdsa_sha2_256f",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 205 https://datatracker.ietf.org/doc/html/draft-reddy-tls-slhdsa-01/
    ),
    0x0917: T(
        name="slhdsa_shake_128s",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 205 https://datatracker.ietf.org/doc/html/draft-reddy-tls-slhdsa-01/
    ),
    0x0918: T(
        name="slhdsa_shake_128f",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 205 https://datatracker.ietf.org/doc/html/draft-reddy-tls-slhdsa-01/
    ),
    0x0919: T(
        name="slhdsa_shake_192s",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 205 https://datatracker.ietf.org/doc/html/draft-reddy-tls-slhdsa-01/
    ),
    0x091A: T(
        name="slhdsa_shake_192f",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 205 https://datatracker.ietf.org/doc/html/draft-reddy-tls-slhdsa-01/
    ),
    0x091B: T(
        name="slhdsa_shake_256s",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 205 https://datatracker.ietf.org/doc/html/draft-reddy-tls-slhdsa-01/
    ),
    0x091C: T(
        name="slhdsa_shake_256f",
        iana_recommendation="N",
        pqc_safety="pure",
        pqc_state="draft",  # FIPS 205 https://datatracker.ietf.org/doc/html/draft-reddy-tls-slhdsa-01/
    ),
}
