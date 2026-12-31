"""The entries in public standards that checks point to.

Titles are short paraphrases, not quotations. Read the linked standard for the
exact wording. A check can only cite an entry listed here, so a typo in an id
fails at import instead of ending up in a report.
"""

from __future__ import annotations

from postureforge.models import Reference

# OWASP Application Security Verification Standard 5.0. (L1) is the baseline
# level and (L3) the strictest.
_ASVS = {
    "1.2.1": "(L1) Output is encoded for the place where it is shown",
    "1.2.4": "(L1) Database queries are parameterised",
    "1.2.5": "(L1) Operating system commands are protected against injection",
    "3.3.1": "(L1) Cookies have the Secure attribute",
    "3.3.2": "(L2) Cookies set SameSite to suit their purpose",
    "3.3.4": "(L2) Cookies that scripts must not read have HttpOnly",
    "3.4.1": "(L1) Strict-Transport-Security is sent, for at least one year",
    "3.4.2": "(L1) Cross-origin access is fixed or limited to an allowlist",
    "3.4.3": "(L2) A Content-Security-Policy limits what the page can load",
    "3.4.4": "(L2) X-Content-Type-Options: nosniff is sent",
    "3.4.5": "(L2) A Referrer-Policy stops URLs leaking to other sites",
    "3.4.6": "(L2) CSP frame-ancestors controls who can frame the page",
    "3.4.8": "(L3) Cross-Origin-Opener-Policy isolates the page's window",
    "3.6.1": "(L3) External scripts and styles are integrity checked",
    "8.2.1": "(L1) Functions are limited to users with explicit permission",
    "8.2.2": "(L1) Data is limited to users with permission for that record",
    "11.4.1": "(L1) Only approved hash functions are used",
    "12.1.1": "(L1) Only current TLS versions are enabled",
    "12.2.1": "(L1) TLS is used for all client connections, with no fallback",
    "12.2.2": "(L1) Public services use publicly trusted certificates",
    "13.3.1": "(L2) Secrets are kept in a secret store, not in the code",
    "13.4.1": "(L1) Source control folders are not reachable",
    "13.4.2": "(L2) Debug modes are off in production",
    "13.4.3": "(L2) Directory listings are off",
    "13.4.4": "(L2) The HTTP TRACE method is off",
    "13.4.5": "(L2) API docs and monitoring pages are not exposed by accident",
    "13.4.6": "(L3) Detailed version information is not exposed",
    "13.4.7": "(L3) The web server only serves the file types it should",
    "8.3.1": "(L1) Authorization is enforced on the server, not by client-side code",
}

_TOP10 = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A10": "Mishandling of Exceptional Conditions",
}

# OWASP Web Security Testing Guide.
_WSTG = {
    "INFO-02": "Fingerprint Web Server",
    "INFO-08": "Fingerprint Web Application Framework",
    "CONF-02": "Test Application Platform Configuration",
    "CONF-04": "Review Old Backup and Unreferenced Files",
    "CONF-05": "Enumerate Infrastructure and Application Admin Interfaces",
    "CONF-06": "Test HTTP Methods",
    "CONF-07": "Test HTTP Strict Transport Security",
    "CONF-12": "Testing for Content Security Policy",
    "CONF-14": "Test Other HTTP Security Header Misconfigurations",
    "IDNT-04": "Testing for Account Enumeration and Guessable User Account",
    "ATHZ-02": "Testing for Bypassing Authorization Schema",
    "ATHZ-04": "Testing for Insecure Direct Object References",
    "INPV-05": "Testing for SQL Injection",
    "INPV-12": "Testing for Command Injection",
    "CLNT-01": "Testing for DOM-Based Cross Site Scripting",
    "SESS-02": "Testing for Cookies Attributes",
    "ERRH-02": "Testing for Stack Traces",
    "CRYP-01": "Testing for Weak Transport Layer Security",
    "CRYP-03": "Testing for Sensitive Information Sent Via Unencrypted Channels",
    "CLNT-07": "Test Cross Origin Resource Sharing",
    "CLNT-09": "Testing for Clickjacking",
    "CLNT-14": "Testing for Reverse Tabnabbing",
}

_CWE = {
    78: "Improper Neutralization of Special Elements used in an OS Command",
    79: "Improper Neutralization of Input During Web Page Generation",
    89: "Improper Neutralization of Special Elements used in an SQL Command",
    200: "Exposure of Sensitive Information to an Unauthorized Actor",
    285: "Improper Authorization",
    209: "Generation of Error Message Containing Sensitive Information",
    295: "Improper Certificate Validation",
    306: "Missing Authentication for Critical Function",
    319: "Cleartext Transmission of Sensitive Information",
    326: "Inadequate Encryption Strength",
    328: "Use of Weak Hash",
    353: "Missing Support for Integrity Check",
    489: "Active Debug Code",
    527: "Exposure of Version-Control Repository",
    538: "Insertion of Sensitive Information into Externally-Accessible File",
    548: "Exposure of Information Through Directory Listing",
    614: "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
    639: "Authorization Bypass Through User-Controlled Key",
    693: "Protection Mechanism Failure",
    798: "Use of Hard-coded Credentials",
    862: "Missing Authorization",
    942: "Permissive Cross-domain Policy with Untrusted Domains",
    1004: "Sensitive Cookie Without 'HttpOnly' Flag",
    1021: "Improper Restriction of Rendered UI Layers or Frames",
    1275: "Sensitive Cookie with Improper SameSite Attribute",
}

_GUIDES = {
    "sql": (
        "SQL Injection Prevention Cheat Sheet",
        "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    ),
    "authorization": (
        "Authorization Cheat Sheet",
        "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
    ),
    "idor": (
        "Insecure Direct Object Reference Prevention Cheat Sheet",
        "https://cheatsheetseries.owasp.org/cheatsheets/"
        "Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html",
    ),
    "headers": (
        "HTTP Headers Cheat Sheet",
        "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
    ),
    "tls": (
        "Transport Layer Security Cheat Sheet",
        "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
    ),
    "injection": (
        "SQL Injection Prevention Cheat Sheet",
        "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    ),
    "authz": (
        "Authorization Cheat Sheet",
        "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
    ),
}


def asvs(id: str) -> Reference:
    return Reference("OWASP ASVS 5.0", id, _ASVS[id], "https://owasp.org/www-project-asvs/")


def top10(id: str) -> Reference:
    return Reference("OWASP Top 10", f"{id}:2025", _TOP10[id], "https://owasp.org/Top10/2025/")


def wstg(id: str) -> Reference:
    return Reference("OWASP WSTG", f"WSTG-{id}", _WSTG[id], "https://wstg.owasp.org/latest/")


def cwe(id: int) -> Reference:
    return Reference(
        "CWE", f"CWE-{id}", _CWE[id], f"https://cwe.mitre.org/data/definitions/{id}.html"
    )


def guide(name: str) -> Reference:
    title, url = _GUIDES[name]
    return Reference("OWASP Cheat Sheets", name, title, url)
