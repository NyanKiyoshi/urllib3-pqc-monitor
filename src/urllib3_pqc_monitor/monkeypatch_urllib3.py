"""Opt-in instrumentation of urllib3 HTTPS connections."""

import urllib3.connection
import urllib3.connectionpool
import wrapt
from urllib3 import HTTPSConnectionPool

from .connections import AuditedHTTPSConnection


def _new_audited_connection(wrapped, instance, args, kwargs):
    return AuditedHTTPSConnection(*args, **kwargs)


def _wrapper_state(wrapper):
    try:
        return object.__getattribute__(wrapper, "_self_pqc_monitor_state")
    except AttributeError:
        return None


def _patch_reference(owner, name):
    current = getattr(owner, name)
    while hasattr(current, "__wrapped__"):
        state = _wrapper_state(current)
        if state is not None and state["enabled"]:
            return
        current = current.__wrapped__

    state = {"enabled": True}
    wrapper = wrapt.FunctionWrapper(
        getattr(owner, name), _new_audited_connection, enabled=lambda: state["enabled"]
    )
    wrapper._self_pqc_monitor_state = state
    setattr(owner, name, wrapper)


def _unpatch_reference(owner, name):
    current = getattr(owner, name)
    while hasattr(current, "__wrapped__"):
        state = _wrapper_state(current)
        if state is not None:
            state["enabled"] = False
        current = current.__wrapped__

    current = getattr(owner, name)
    while _wrapper_state(current) is not None:
        current = current.__wrapped__
    setattr(owner, name, current)

    # wrapt wrappers allow their wrapped callable to be replaced. Remove any
    # disabled audit wrappers beneath them without discarding the outer wrapper.
    while isinstance(current, wrapt.FunctionWrapper):
        wrapped = current.__wrapped__
        while _wrapper_state(wrapped) is not None:
            wrapped = wrapped.__wrapped__
            current.__wrapped__ = wrapped
        current = wrapped


def patch_urllib3() -> None:
    _patch_reference(urllib3.connection, "HTTPSConnection")
    _patch_reference(urllib3.connectionpool, "HTTPSConnection")
    _patch_reference(HTTPSConnectionPool, "ConnectionCls")


def unpatch_urllib3() -> None:
    """Disable our wrappers without removing wrappers installed by other code."""
    _unpatch_reference(urllib3.connection, "HTTPSConnection")
    _unpatch_reference(urllib3.connectionpool, "HTTPSConnection")
    _unpatch_reference(HTTPSConnectionPool, "ConnectionCls")
