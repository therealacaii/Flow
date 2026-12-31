"""Flow's macOS-only build of the local mitmproxy_rs interface."""
import sys

from .mitmproxy_rs import Stream, local

sys.modules[__name__ + ".local"] = local
__all__ = ["Stream", "local"]
