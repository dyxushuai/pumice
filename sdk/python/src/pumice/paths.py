"""Runtime socket and offline image path resolution matching `pumice-cli` and `pumiced`."""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_SOCKET_NAME = "pumiced.sock"


def resolve_socket_path(explicit: str | os.PathLike[str] | None = None) -> Path:
    """Resolve `pumiced` Unix domain socket path.

    Precedence matches `pumice-cli`:
    1. `explicit` argument
    2. `$PUMICE_SOCKET`
    3. `$XDG_RUNTIME_DIR/pumice/pumiced.sock`
    4. `/tmp/pumice-<euid>/pumiced.sock`
    """
    if explicit is not None:
        return Path(explicit)
    from_env = os.environ.get("PUMICE_SOCKET", "").strip()
    if from_env:
        return Path(from_env)
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_runtime:
        return Path(xdg_runtime) / "pumice" / DEFAULT_SOCKET_NAME
    return Path(f"/tmp/pumice-{os.geteuid()}") / DEFAULT_SOCKET_NAME


def socket_to_grpc_target(socket_path: str | os.PathLike[str]) -> str:
    """Format a filesystem path as a gRPC Unix domain socket target URI."""
    raw = os.fspath(socket_path)
    if raw.startswith("unix:"):
        return raw
    abs_path = os.path.abspath(raw)
    return f"unix://{abs_path}"


def resolve_assets_dir(explicit: str | os.PathLike[str] | None = None) -> Path:
    """Resolve the default offline assets directory."""
    if explicit is not None:
        return Path(explicit)
    from_env = os.environ.get("PUMICE_ASSETS_DIR", "").strip()
    if from_env:
        return Path(from_env)
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data:
        return Path(xdg_data) / "pumice" / "assets" / "default"
    home = os.environ.get("HOME", "").strip()
    if home:
        return Path(home) / ".local" / "share" / "pumice" / "assets" / "default"
    return Path(".local/share/pumice/assets/default")


def resolve_images_dir(explicit: str | os.PathLike[str] | None = None) -> Path:
    """Resolve the directory storing offline imported OCI images."""
    if explicit is not None:
        return Path(explicit)
    from_env = os.environ.get("PUMICE_IMAGES_DIR", "").strip()
    if from_env:
        return Path(from_env)
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data:
        return Path(xdg_data) / "pumice" / "images"
    home = os.environ.get("HOME", "").strip()
    if home:
        return Path(home) / ".local" / "share" / "pumice" / "images"
    return Path(".local/share/pumice/images")


def resolve_image_assets_dir(
    image: str,
    *,
    images_dir: str | os.PathLike[str] | None = None,
    default_assets_dir: str | os.PathLike[str] | None = None,
) -> Path:
    """Resolve an imported image name (`'default'` or `pumice image ls` name) to its asset dir."""
    if image == "default":
        return resolve_assets_dir(default_assets_dir)
    if (
        not image
        or "/" in image
        or "\\" in image
        or image in {".", ".."}
        or image.startswith(".")
    ):
        raise ValueError(f"invalid image name: {image!r}")
    base = resolve_images_dir(images_dir)
    candidate = base / image
    if not (candidate / "manifest.json").is_file():
        raise FileNotFoundError(
            f"imported image {image!r} not found under {base} (run `pumice image ls`)"
        )
    return candidate
