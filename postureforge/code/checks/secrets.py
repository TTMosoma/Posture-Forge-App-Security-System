"""Are there secrets or weak algorithms in the code?"""

from __future__ import annotations

import re

from postureforge.models import Severity, failed, passed
from postureforge.registry import check
from postureforge.standards import asvs, cwe, top10

# Keys that can be recognised by their shape alone.
_KNOWN = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_\w{36}\b"
    r"|\bsk_live_\w{16,}|\bxox[abprs]-[\w-]{20,}|\bAIza[\w-]{35}\b"
)
_NAMED = re.compile(
    r"""(?P<name>[\w.:-]*(?:password|passwd|passphrase|secret|api[_-]?key|access[_-]?token|(?:private|signing)[_-]?key))
    ["']?\s*[:=]\s*(?P<quote>["'])(?P<value>[^"'\s]{8,})(?P=quote)""",
    re.IGNORECASE | re.VERBOSE,
)
_CONNECTION = re.compile(r"\b(?P<name>Password|Pwd)\s*=\s*(?P<value>[^;\"'\s]{4,})(?=[;\"'])")
# Not a secret: an example, or a place where the real value is filled in later.
_PLACEHOLDER = re.compile(r"example|change.?me|your|placeholder|xxxx|\*\*\*|[<{$%]", re.IGNORECASE)
_WEAK_HASH = re.compile(
    r"\b(?:HMAC)?(MD5|SHA1)(?:CryptoServiceProvider|Managed)?\s*(?:\.\s*(?:HashData|Create)|\()"
    r"|createHash\(\s*['\"](md5|sha1)"
)


@check(
    id="PF-CODE-020",
    title="No passwords or keys in the code",
    area="code",
    severity=Severity.HIGH,
    why="Everyone who can read the code has the secret, and git keeps it after you delete it.",
    how="Looks for keys with a known shape, for names such as password or apiKey that are "
    "given a fixed text, and for passwords in connection strings. Skips obvious examples. "
    "The report names the place and never the value.",
    fix="Replace the secret with a new one first, because the old one is known. Then read it "
    "from an environment variable or a secret store.",
    references=(asvs("13.3.1"), top10("A07"), cwe(798)),
)
def hard_coded(project):
    bad = []
    for file in project.files:
        for found in _KNOWN.finditer(file.code):
            bad.append(f"{file.place(found.start())}: a key or token")
        for pattern in (_NAMED, _CONNECTION):
            for found in pattern.finditer(file.code):
                if not _PLACEHOLDER.search(found["value"]):
                    bad.append(f"{file.place(found.start())}: {found['name']}")
    if bad:
        return failed("Secrets seem to be written in the code.", dict.fromkeys(bad))
    return passed("No passwords or keys were recognised.")


@check(
    id="PF-CODE-021",
    title="No broken hash functions",
    area="code",
    severity=Severity.LOW,
    why="Two different inputs with the same MD5 or SHA-1 can be made on purpose, so these no "
    "longer prove that something is unchanged. For passwords they are far too fast.",
    how="Looks for MD5 and SHA-1 calls in C# and Node.",
    fix="Use SHA-256, or HMAC with SHA-256 for a signature. For passwords use a slow hash "
    "made for it, such as the one in ASP.NET Core Identity. If another company's service "
    "demands MD5, keep it to that one call.",
    references=(asvs("11.4.1"), top10("A04"), cwe(328)),
)
def weak_hash(project):
    bad = [
        f"{file.place(found.start())}: {(found[1] or found[2]).upper()}"
        for file in project.files
        if file.is_script
        for found in _WEAK_HASH.finditer(file.code)
    ]
    if bad:
        return failed("MD5 or SHA-1 is used. Check what for.", bad)
    return passed("No MD5 or SHA-1 was found.")
