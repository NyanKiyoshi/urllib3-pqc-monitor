import dataclasses
from collections.abc import Callable

from .tls_parameters import (
    TLS_GROUPS,
    TLS_SIGNATURE_SCHEMES,
    TLSGroup,
    TLSSignatureScheme,
)


@dataclasses.dataclass
class TLSDetails:
    host: str
    port: int
    server_hostname: str | None
    version: str | None
    cipher: tuple[str, str, int] | None
    key_share_group_id: int | None
    server_signature_scheme_id: int | None
    client_signature_scheme_id: int | None

    @property
    def key_share_group(self) -> TLSGroup | None:
        if self.key_share_group_id is None:
            return None
        return TLS_GROUPS.get(self.key_share_group_id)

    @staticmethod
    def _get_signature_scheme(scheme: int | None) -> TLSSignatureScheme | None:
        if scheme is None:
            return None
        return TLS_SIGNATURE_SCHEMES.get(scheme)

    @property
    def server_signature_scheme(self) -> TLSSignatureScheme | None:
        return self._get_signature_scheme(self.server_signature_scheme_id)

    @property
    def client_signature_scheme(self) -> TLSSignatureScheme | None:
        return self._get_signature_scheme(self.client_signature_scheme_id)

    def asdict(self) -> dict:
        details = dataclasses.asdict(self)
        details["key_share_group"] = self.key_share_group
        details["server_signature_scheme"] = self.server_signature_scheme
        details["client_signature_scheme"] = self.client_signature_scheme
        return details


T_TLS_DETAILS_CALLBACK = Callable[[TLSDetails | None], None]
