# SPDX-License-Identifier: CC0-1.0
# See LICENSE in this directory and https://www.iana.org/help/licensing-terms.

from dataclasses import dataclass
from functools import cached_property
from typing import Literal as L


@dataclass
class TLSGroup:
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
            raise AssertionError("Unexpected PCQ state vaule: null")
        return True, self.pqc_state


T = TLSGroup

# From https://www.iana.org/assignments/tls-parameters#tls-parameters-8
# Retrieved on 2026-12-05
TLS_GROUPS = {
    1: T(
        name="sect163k1",
        iana_recommendation="D",
    ),
    2: T(
        name="sect163r1",
        iana_recommendation="D",
    ),
    3: T(
        name="sect163r2",
        iana_recommendation="D",
    ),
    4: T(
        name="sect193r1",
        iana_recommendation="D",
    ),
    5: T(
        name="sect193r2",
        iana_recommendation="D",
    ),
    6: T(
        name="sect233k1",
        iana_recommendation="D",
    ),
    7: T(
        name="sect233r1",
        iana_recommendation="D",
    ),
    8: T(
        name="sect239k1",
        iana_recommendation="D",
    ),
    9: T(
        name="sect283k1",
        iana_recommendation="N",
        # sect283k1 (k-283) is deprecated (NIST SP 800-186)
        pqc_safety="no",
    ),
    10: T(
        name="sect283r1",
        iana_recommendation="N",
        # sect283r1 (B-283) is deprecated (NIST SP 800-186)
        pqc_safety="no",
    ),
    11: T(
        name="sect409k1",
        iana_recommendation="N",
        # sect409k1 (K-409) is deprecated (NIST SP 800-186)
        pqc_safety="no",
    ),
    12: T(
        name="sect409r1",
        iana_recommendation="N",
        # sect409r1 (B-409) is deprecated (NIST SP 800-186)
        pqc_safety="no",
    ),
    13: T(
        name="sect571k1",
        iana_recommendation="N",
        # sect571k1 (K-571) is deprecated (NIST SP 800-186)
        pqc_safety="no",
    ),
    14: T(
        name="sect571r1",
        iana_recommendation="N",
        # sect571r1 (B-571) is deprecated (NIST SP 800-186)
        pqc_safety="no",
    ),
    15: T(
        name="secp160k1",
        iana_recommendation="D",
    ),
    16: T(
        name="secp160r1",
        iana_recommendation="D",
    ),
    17: T(
        name="secp160r2",
        iana_recommendation="D",
    ),
    18: T(
        name="secp192k1",
        iana_recommendation="D",
    ),
    19: T(
        name="secp192r1",
        iana_recommendation="D",
    ),
    20: T(
        name="secp224k1",
        iana_recommendation="D",
    ),
    21: T(
        name="secp224r1",
        iana_recommendation="D",
    ),
    22: T(
        name="secp256k1",
        iana_recommendation="N",
        # Source: publication by IonQ titled: "IonQ's Fully Compiled, End-to-End
        # Resource Estimate for Breaking 256-Bit Elliptic-Curve Signatures"
        # (256-bit ECDLP)
        pqc_safety="no",
    ),
    23: T(
        name="secp256r1",
        iana_recommendation="Y",
        pqc_safety="no",  # ECDSA P-256
    ),
    24: T(
        name="secp384r1",
        iana_recommendation="Y",
        pqc_safety="no",  # ECDSA P-384
    ),
    25: T(
        name="secp521r1",
        iana_recommendation="N",
        pqc_safety="no",  # ECDSA P-521
    ),
    26: T(
        name="brainpoolP256r1",
        iana_recommendation="N",
        pqc_safety="no",  # Uses EC
    ),
    27: T(
        name="brainpoolP384r1",
        iana_recommendation="N",
        pqc_safety="no",  # Uses EC
    ),
    28: T(
        name="brainpoolP512r1",
        iana_recommendation="N",
        pqc_safety="no",  # Uses EC
    ),
    29: T(
        name="x25519",
        iana_recommendation="Y",
        pqc_safety="no",  # Uses EC (Curve25519)
    ),
    30: T(
        name="x448",
        iana_recommendation="Y",
        pqc_safety="no",  # Uses EC (Curve448)
    ),
    31: T(
        name="brainpoolP256r1tls13",
        iana_recommendation="N",
        pqc_safety="no",  # ECDHE on the brainpoolP256r1 curve
    ),
    32: T(
        name="brainpoolP384r1tls13",
        iana_recommendation="N",
        pqc_safety="no",
    ),
    33: T(
        name="brainpoolP512r1tls13",
        iana_recommendation="N",
        pqc_safety="no",
    ),
    34: T(
        name="GC256A",
        iana_recommendation="N",
        pqc_safety="no",  # all seven GOST groups are vulnerable (EC)
    ),
    35: T(
        name="GC256B",
        iana_recommendation="N",
        pqc_safety="no",  # all seven GOST groups are vulnerable (EC)
    ),
    36: T(
        name="GC256C",
        iana_recommendation="N",
        pqc_safety="no",  # all seven GOST groups are vulnerable (EC)
    ),
    37: T(
        name="GC256D",
        iana_recommendation="N",
        pqc_safety="no",  # all seven GOST groups are vulnerable (EC)
    ),
    38: T(
        name="GC512A",
        iana_recommendation="N",
        pqc_safety="no",  # all seven GOST groups are vulnerable (EC)
    ),
    39: T(
        name="GC512B",
        iana_recommendation="N",
        pqc_safety="no",  # all seven GOST groups are vulnerable (EC)
    ),
    40: T(
        name="GC512C",
        iana_recommendation="N",
        pqc_safety="no",  # all seven GOST groups are vulnerable (EC)
    ),
    41: T(
        name="curveSM2",
        iana_recommendation="N",
        pqc_safety="no",  # Uses EC
    ),
    42: T(
        name="bign-curve256v1",
        iana_recommendation="N",
        pqc_safety="no",  # Uses EC
    ),
    43: T(
        name="bign-curve384v1",
        iana_recommendation="N",
        pqc_safety="no",  # Uses EC
    ),
    44: T(
        name="bign-curve512v1",
        iana_recommendation="N",
        pqc_safety="no",  # Uses EC
    ),
    256: T(
        name="ffdhe2048",
        iana_recommendation="N",
        pqc_safety="no",  # Uses finite-field DH
    ),
    257: T(
        name="ffdhe3072",
        iana_recommendation="N",
        pqc_safety="no",  # Uses finite-field DH
    ),
    258: T(
        name="ffdhe4096",
        iana_recommendation="N",
        pqc_safety="no",  # Uses finite-field DH
    ),
    259: T(
        name="ffdhe6144",
        iana_recommendation="N",
        pqc_safety="no",  # Uses finite-field DH
    ),
    260: T(
        name="ffdhe8192",
        iana_recommendation="N",
        pqc_safety="no",  # Uses finite-field DH
    ),
    512: T(
        name="MLKEM512",
        iana_recommendation="N",
        pqc_safety="pure",
    ),
    513: T(
        name="MLKEM768",
        iana_recommendation="N",
        pqc_safety="pure",
    ),
    514: T(
        name="MLKEM1024",
        iana_recommendation="N",
        pqc_safety="pure",
    ),
    4585: T(
        name="SecP256r1MLKEM512",
        iana_recommendation="N",
        pqc_safety="hybrid",
        pqc_state="draft",
    ),
    4586: T(
        name="MLKEM512X25519",
        iana_recommendation="N",
        pqc_safety="hybrid",
        pqc_state="draft",
    ),
    4587: T(
        name="SecP256r1MLKEM768",
        iana_recommendation="N",
    ),
    4588: T(
        name="X25519MLKEM768",
        iana_recommendation="Y",
        pqc_safety="hybrid",
    ),
    4589: T(
        name="SecP384r1MLKEM1024",
        iana_recommendation="N",
        pqc_safety="hybrid",
    ),
    4590: T(
        name="curveSM2MLKEM768",
        iana_recommendation="N",
        pqc_safety="hybrid",
        pqc_state="draft",
    ),
    4591: T(
        name="MLKEM1024X448",
        iana_recommendation="N",
        pqc_safety="hybrid",
        pqc_state="draft",
    ),
    25497: T(
        name="X25519Kyber768Draft00 (OBSOLETE)",
        iana_recommendation="D",
        pqc_safety="hybrid",
        pqc_state="obsolete",
    ),
    25498: T(
        name="SecP256r1Kyber768Draft00 (OBSOLETE)",
        iana_recommendation="D",
        pqc_safety="hybrid",
        pqc_state="obsolete",
    ),
    65281: T(
        name="arbitrary_explicit_prime_curves",
        iana_recommendation="N",
        pqc_safety="no",  # EC
    ),
    65282: T(
        name="arbitrary_explicit_char2_curves",
        iana_recommendation="N",
        pqc_safety="no",  # EC
    ),
}
