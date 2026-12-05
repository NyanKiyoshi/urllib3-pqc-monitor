from .tls_details import T_TLS_DETAILS_CALLBACK

_configured_callback: T_TLS_DETAILS_CALLBACK | None = None


def set_callback(func: T_TLS_DETAILS_CALLBACK) -> None:
    """Configures the callback for receiving TLS details.

    This is global and should be invoked during Python startup/app initialization.
    """
    global _configured_callback
    _configured_callback = func


def get_callback() -> T_TLS_DETAILS_CALLBACK | None:
    return _configured_callback
