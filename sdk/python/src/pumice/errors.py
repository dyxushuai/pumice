"""Typed exception hierarchy mapped from `pumiced` gRPC status codes."""

from __future__ import annotations

from typing import NoReturn

import grpc


class PumiceError(Exception):
    """Base error raised by the Pumice Python SDK."""

    def __init__(
        self,
        message: str,
        *,
        code: grpc.StatusCode | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.__cause__ = cause


class SandboxNotFoundError(PumiceError):
    """Raised when a sandbox or checkpoint ID does not exist (`NOT_FOUND`)."""


class PreconditionError(PumiceError):
    """Raised when host prerequisites or sandbox state disallow an operation
    (`FAILED_PRECONDITION`).
    """


class InvalidArgumentError(PumiceError):
    """Raised on malformed request arguments (`INVALID_ARGUMENT`)."""


class PumiceTimeoutError(PumiceError):
    """Raised when an RPC or boot/exec operation exceeds its deadline (`DEADLINE_EXCEEDED`)."""


class UnauthorizedError(PumiceError):
    """Raised when hub or gateway bearer authentication fails (`401`/`403`)."""


class UnavailableError(PumiceError):
    """Raised when `pumiced` cannot be reached over its Unix domain socket (`UNAVAILABLE`)."""


def raise_for_rpc_error(err: grpc.RpcError) -> NoReturn:
    """Translate a `grpc.RpcError` into the narrowest `PumiceError` subclass."""
    code = err.code()
    details = err.details() or str(err)
    message = f"{code.name}: {details}"
    if code == grpc.StatusCode.NOT_FOUND:
        raise SandboxNotFoundError(message, code=code, cause=err)
    if code == grpc.StatusCode.FAILED_PRECONDITION:
        raise PreconditionError(message, code=code, cause=err)
    if code == grpc.StatusCode.INVALID_ARGUMENT:
        raise InvalidArgumentError(message, code=code, cause=err)
    if code == grpc.StatusCode.DEADLINE_EXCEEDED:
        raise PumiceTimeoutError(message, code=code, cause=err)
    if code == grpc.StatusCode.UNAVAILABLE:
        raise UnavailableError(message, code=code, cause=err)
    raise PumiceError(message, code=code, cause=err)
