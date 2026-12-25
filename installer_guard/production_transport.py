"""Production networking is intentionally unavailable.

These named boundaries have no socket, DNS, HTTP or fallback implementation.
Fixture injections are separate types and never register a live authority.
"""
def resolve(*args,**kwargs):
    raise ValueError("E_LIVE_DISABLED")
def connect(*args,**kwargs):
    raise ValueError("E_LIVE_DISABLED")
def open_response(*args,**kwargs):
    raise ValueError("E_LIVE_DISABLED")
