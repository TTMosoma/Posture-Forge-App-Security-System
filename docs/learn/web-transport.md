# Encryption

Code for this chapter: `postureforge/web/checks/transport.py`

HTTPS does two jobs. It hides the traffic, and it proves that you reached the right server. TLS is the
protocol underneath, and a connection starts with a handshake: both sides agree on a version and a
cipher, and the server shows its certificate.

Both TLS checks open their own connection without the HTTP client. They ask the scope guard
themselves first, and your port must do that too.

### PF-WEB-001: All traffic uses HTTPS

**Concept.** Over plain HTTP, anyone between the visitor and the server can read and change the traffic:
the Wi-Fi in a café, a hacked router, the provider.

**How it works**

1. The site is on HTTP -> fail, high. On a local address -> not applicable.
2. It is on HTTPS, but not on port 443 -> pass, with a note that plain HTTP was not tried.
3. Otherwise request `http://` on the same host.
4. The connection is refused -> pass, because plain HTTP is off. Any other failure, such as a timeout, ->
   not tested, because a firewall may be hiding the answer.
5. A redirect to an address starting with `https://` -> pass. Any other answer -> fail.

**In .NET.** Step 4 needs the reason for the failure. It is inside the exception: an
`HttpRequestException` whose `InnerException` is a `SocketException` with `SocketErrorCode` equal to
`ConnectionRefused`. The exception's own `HttpRequestError` only says `ConnectionError`.

**Test your port.** Port 80 answers 301 to `https://` -> pass. Port 80 answers 200 -> fail. Port 80 closed ->
pass. Port 80 times out -> not tested.

**Read up.** [OWASP Transport Layer Security](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html).

### PF-WEB-002: Old TLS versions are off

**Concept.** TLS 1.0 and 1.1 rely on hash functions that are now broken, and were formally retired in 2021.
While a server still accepts them, an attacker may be able to push a connection down to them.

**How it works**

1. For each of TLS 1.0, 1.1, 1.2 and 1.3, try a handshake that offers only that version. Ignore the
   certificate.
2. For this test only, allow all old ciphers. Modern OpenSSL refuses them, and then you would be testing
   your own computer.
3. Each answer is accepted, refused or "could not be tested". It is the last one when our own side
   refused to try, or when the connection failed for another reason.
4. 1.0 or 1.1 accepted -> fail, medium.
5. Neither 1.2 nor 1.3 accepted -> not tested.
6. 1.0 or 1.1 could not be tested -> not tested. Otherwise pass.

**In .NET.** The hardest one to port, and a direct translation gives a **false pass**. Use `TcpClient` and
`SslStream` with `EnabledSslProtocols` set to one version. `SslProtocols.Tls` gives warning
`SYSLIB0039`, which you can switch off for this one line.

- We tried .NET 10 on Ubuntu 24.04 against a server that only speaks TLS 1.0. Python connected. .NET
  threw `AuthenticationException` before sending anything, and that looks the same as a refusal.
- The reason is two levels down, in `InnerException.InnerException`: `no protocols available`. Treat that
  as "could not be tested" and never as "refused".
- To really test it, start the program with the environment variable `OPENSSL_CONF` pointing to a
  separate file that sets `MinProtocol = TLSv1` and `CipherString = ALL:@SECLEVEL=0`. With that, .NET
  connected. Never change the computer's own OpenSSL settings for this.
- `CipherSuitesPolicy` did not help, and it does not work on Windows. There, Windows itself (Schannel)
  decides which versions are allowed, and newer releases have the old ones off.

Prove that your check can fail before you trust it when it passes.

**Test your port.** A server that allows TLS 1.0 and up -> fail, naming both 1.0 and 1.1. A server with 1.2 and
1.3 -> pass. `tests/test_transport.py` shows how to start such servers.

**Read up.** [RFC 8996, which retired them](https://www.rfc-editor.org/rfc/rfc8996),
[TLS best practices in .NET](https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-best-practices),
[SYSLIB0039](https://learn.microsoft.com/en-us/dotnet/fundamentals/syslib-diagnostics/syslib0039).

### PF-WEB-003: The certificate is trusted and not about to expire

**Concept.** Encryption to the wrong server is worthless. A certificate, signed by an authority your computer
trusts, ties a host name to a key. When it is expired or wrong, visitors see a warning, and people who
get used to clicking past it will also click past a real attack.

**How it works**

1. Not applicable without HTTPS, or on a local address, which cannot have a public certificate.
2. Do a handshake with full checking: issuer, host name and dates.
3. Checking fails -> fail, high, with the reason. The connection fails for another reason -> not tested.
4. Expires in less than 14 days -> fail, medium, because automatic renewal has probably stopped.
5. Otherwise pass, with the days left.

**In .NET.** `SslStream` with a `RemoteCertificateValidationCallback`. It gives you the certificate, the
chain and `SslPolicyErrors`. Save those and decide afterwards.

- `SslPolicyErrors.None` is the only good value. `RemoteCertificateNameMismatch` is a wrong host name.
  For `RemoteCertificateChainErrors`, the reason is in `chain.ChainStatus`.
- `X509Certificate2.NotAfter` is in local time. Use `ToUniversalTime()` before you compare it with
  `DateTime.UtcNow`.
- Set `TargetHost`, or the host name cannot be checked.
- Python tells a certificate problem and a network problem apart by the type of exception. In .NET you
  tell them apart by whether your callback saw an error.

**Test your port.** A self-signed certificate -> high. The same one, trusted for the test, with 90 days left ->
pass, and with 5 days -> medium. [badssl.com](https://badssl.com/) has public examples made for testing
clients.

**Read up.** [SslStream](https://learn.microsoft.com/en-us/dotnet/api/system.net.security.sslstream),
[Let's Encrypt: how it works](https://letsencrypt.org/how-it-works/).
