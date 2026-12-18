"""Controlled diagnostics for humans and automation."""


class InputError(ValueError):
    """An expected failure with a stable, non-sensitive identifier."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
