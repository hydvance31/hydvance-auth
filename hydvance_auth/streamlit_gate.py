"""Streamlit side of the gate.

Streamlit keeps one WebSocket per browser tab, and st.context.headers are
the headers of that WebSocket's opening request: the token is verified once
when the session opens and the identity is kept in session_state for the
reruns that follow. The portal re-checks the user's access every 30 s and
closes the WebSocket when it is withdrawn; the reconnect then gets refused.
"""
from __future__ import annotations

import hashlib

import streamlit as st

from .identity import HEADER, AuthError, Identity, app_slug, dev_identity, verify_token

_KEY = "_hydvance_identity"


def _dev_identity() -> Identity | None:
    """Local developer mode (see identity.dev_identity): a refused
    configuration stops the page instead of opening it."""
    try:
        return dev_identity()
    except AuthError as exc:
        st.error(f"Configuration refused. {exc}")
        st.stop()


def require_identity(slug: str | None = None) -> Identity:
    """The portal user, or a stopped page. `slug` is only needed when the app
    has no [app] id in hydvance-app.toml and runs outside the portal."""
    token = st.context.headers.get(HEADER, "")
    fingerprint = hashlib.sha256(token.encode()).hexdigest() if token else ""
    cached = st.session_state.get(_KEY)
    if cached and cached[0] == fingerprint:
        return cached[1]
    if not token:
        dev = _dev_identity()
        if dev:
            st.session_state[_KEY] = ("", dev)
            return dev
    try:
        me = verify_token(token, app_slug(slug))
    except AuthError:
        st.session_state.pop(_KEY, None)
        st.error("Access denied. This application only opens from the Hydvance application portal.")
        st.stop()
    st.session_state[_KEY] = (fingerprint, me)
    return me
