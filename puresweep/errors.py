"""Errors raised by the PureSweep engine."""


class PureSweepError(Exception):
    """Base class for all user-facing engine failures."""


class UnsupportedFormat(PureSweepError):
    """The file is not a format this engine can safely rewrite."""


class InvalidMedia(PureSweepError):
    """The file claims a supported format but is malformed or truncated."""


class UnsupportedVariant(InvalidMedia):
    """The container is valid but uses a layout the native engine refuses to rewrite."""


class FileTooLarge(PureSweepError):
    """The upload exceeds the configured size limit."""
