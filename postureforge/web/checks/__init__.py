"""Importing this package registers every web check."""

from postureforge.web.checks import (  # noqa: F401
    content,
    cookies,
    cors,
    exposure,
    headers,
    transport,
)
