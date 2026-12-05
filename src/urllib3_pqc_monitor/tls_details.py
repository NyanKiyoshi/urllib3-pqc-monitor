import dataclasses
from collections.abc import Callable

from .tls_parameters import TLS_GROUPS, TLS_SIGNATURE_SCHEMES


@dataclasses.dataclass
class TLSDetails:
    host: str
    port: int
    server_hostname: str | None
    version: str | None
    cipher: tuple[str, str, int] | None
    key_share_group: int | None
    server_signature_scheme: int | None
    client_signature_scheme: int | None

    @property
    def key_share_group_name(self) -> str | None:
        if self.key_share_group is None:
            return None
        return TLS_GROUPS.get(self.key_share_group)

    @staticmethod
    def _get_signature_scheme_name(scheme: int | None) -> str | None:
        if scheme is None:
            return None
        return TLS_SIGNATURE_SCHEMES.get(scheme)

    @property
    def server_signature_scheme_name(self) -> str | None:
        return self._get_signature_scheme_name(self.server_signature_scheme)

    @property
    def client_signature_scheme_name(self) -> str | None:
        return self._get_signature_scheme_name(self.client_signature_scheme)

    def asdict(self) -> dict:
        details = dataclasses.asdict(self)
        details["key_share_group_name"] = self.key_share_group_name
        details["server_signature_scheme_name"] = self.server_signature_scheme_name
        details["client_signature_scheme_name"] = self.client_signature_scheme_name
        return details


T_TLS_DETAILS_CALLBACK = Callable[[TLSDetails | None], None]
