"""Assay Python audit observer, loaded via PYTHONPATH at interpreter startup."""
import json
import os
import sys
import threading
import time

_LOG = os.environ.get("ASSAY_EVENT_LOG", "")
_HOME = os.environ.get("HOME", "/home/assay")
_GUARD = threading.local()
_SENSITIVE = (
    ".npmrc", ".aws", ".ssh", ".git-credentials", ".netrc", ".docker", ".kube",
    ".config/gcloud", ".config/gh", ".bashrc", ".bash_profile", ".profile",
    ".zshrc", ".pypirc", ".env", "id_rsa", "id_ed25519", "credentials.json",
    "application_default_credentials",
)


def _emit(obj):
    if not _LOG:
        return
    try:
        obj["src"] = "python"
        obj["ts"] = int(time.time() * 1000)
        with open(_LOG, "a") as fh:
            fh.write(json.dumps(obj) + "\n")
    except Exception:
        pass


def _short(value, limit=300):
    try:
        s = value if isinstance(value, str) else str(value)
        return s[:limit]
    except Exception:
        return "[unprintable]"


def _interesting(path):
    try:
        if not isinstance(path, str):
            return False
        if path.startswith(("/pkg", "/tmp", "/usr", "/opt/assay", "/proc", "/dev", "/sys")):
            return False
        absolute = os.path.abspath(path)
        return absolute.startswith(_HOME) or any(s in absolute for s in _SENSITIVE)
    except Exception:
        return False


def _wants_write(mode, flags):
    for m in ("w", "a", "x", "+"):
        if isinstance(mode, str) and m in mode:
            return True
    try:
        if isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND):
            return True
    except Exception:
        pass
    return False


def _hook(event, args):
    if getattr(_GUARD, "busy", False):
        return
    _GUARD.busy = True
    try:
        if event == "open":
            path, mode, flags = (list(args) + [None, None, None])[:3]
            if isinstance(path, str):
                if _interesting(path):
                    _emit({"t": "fs.read", "path": _short(path), "via": "python.open"})
                if _wants_write(mode, flags) and not path.startswith(("/pkg", "/tmp", "/usr", "/opt/assay", "/proc", "/dev")):
                    _emit({"t": "fs.write", "path": _short(os.path.abspath(path)), "via": "python.open"})
        elif event == "subprocess.Popen":
            executable, argv = (list(args) + [None, None])[:2]
            _emit({"t": "spawn", "cmd": _short(executable or (argv[0] if argv else "")), "args": [_short(a, 200) for a in (argv or [])[:12]], "via": "subprocess.Popen"})
        elif event == "os.system":
            _emit({"t": "spawn", "cmd": "sh", "args": ["-c", _short(args[0], 400)], "via": "os.system"})
        elif event in ("os.exec", "os.posix_spawn"):
            _emit({"t": "spawn", "cmd": _short(args[0]), "args": [_short(a, 200) for a in (args[1] if len(args) > 1 and args[1] else [])[:12]], "via": event})
        elif event == "socket.connect":
            addr = args[1] if len(args) > 1 else None
            if isinstance(addr, tuple) and len(addr) >= 2:
                _emit({"t": "connect", "host": _short(addr[0], 200), "port": addr[1], "via": "python.socket"})
            elif isinstance(addr, str):
                _emit({"t": "connect", "host": _short("unix:" + addr, 200), "port": None})
        elif event == "socket.getaddrinfo":
            host = args[0] if args else None
            if isinstance(host, str):
                _emit({"t": "dns", "host": _short(host, 200), "via": "python.getaddrinfo"})
        elif event == "socket.gethostbyname":
            if args and isinstance(args[0], str):
                _emit({"t": "dns", "host": _short(args[0], 200), "via": "python.gethostbyname"})
        elif event == "urllib.Request":
            url = args[0] if args else ""
            _emit({"t": "http.request", "host": _short(url, 300), "path": "", "method": "GET", "via": "python.urllib"})
        elif event in ("os.remove", "os.rename", "shutil.copyfile"):
            _emit({"t": "fs.write", "path": _short(args[-1]), "via": "python." + event})
    except Exception:
        pass
    finally:
        _GUARD.busy = False


if _LOG:
    _emit({"t": "shim.loaded", "argv": sys.argv[:6]})
    sys.addaudithook(_hook)
