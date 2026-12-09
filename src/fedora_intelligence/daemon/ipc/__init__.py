"""Local IPC adapters (AF_UNIX primary + Session D-Bus native Linux integration)."""

from .dbus_service import DBUS_BUS_NAME, DBUS_OBJECT_PATH, DbusServiceAdapter
from .uds_server import ALLOWED_READ_ONLY_ROUTES, UnixSocketIpcServer

__all__ = [
    "ALLOWED_READ_ONLY_ROUTES",
    "DBUS_BUS_NAME",
    "DBUS_OBJECT_PATH",
    "DbusServiceAdapter",
    "UnixSocketIpcServer",
]
