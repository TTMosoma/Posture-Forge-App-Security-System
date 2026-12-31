# Cookies, CORS and page content

After you sign in, a cookie is usually all that proves who you are. Whoever has it is you. The
browser decides when to send it, and these checks look at the instructions it was given.

## Cookies

Code: `postureforge/web/checks/cookies.py`

All three checks read cookies the same way:

1. Take every `Set-Cookie` header from every response, including redirects.
2. Split on `;`. The first part is `name=value`. The others are attributes, in lower case.
3. Skip a cookie with `Max-Age=0`, because the server is deleting it. A cookie deleted with an old
   `Expires` date is not recognised and still counts.
4. Never report the value. It may be a live session.
5. No cookies -> not applicable. Sign-in pages often set them, so list yours under `paths`.

In .NET, do not use `CookieContainer`. It behaves like a browser: it drops cookies it does not
accept, and those are the ones you want to see. Split the raw header yourself, on the first `=` only.

### PF-WEB-020: Cookies are only sent over HTTPS

**Concept.** Without `Secure`, the browser also sends the cookie over plain HTTP. One `http://` link or
image on your domain is enough for someone on the same Wi-Fi to copy the session.

**How it works**

1. Read the cookies as above.
2. Not applicable on a local address over HTTP, as in normal development.
3. Any cookie without `secure` -> fail, medium, listing the names. Otherwise pass.

**In .NET.** Put the attributes in a dictionary with `StringComparer.OrdinalIgnoreCase`. `Secure` has no
`=`, so its value is empty: test for the key and not for the value.

**Test your port.** On an HTTPS page: `a=1; Secure` -> pass. `a=1; HttpOnly` -> fail.
`a=; Max-Age=0` -> not applicable.

**Read up.** [MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie).

### PF-WEB-021: Scripts cannot read session cookies

**Concept.** If an attacker gets a script onto your page, `document.cookie` gives it every cookie that is
not `HttpOnly`. It sends the session cookie home, and the attacker is signed in as your visitor.

**How it works**

1. Pick cookies whose names suggest a session, such as those containing `sess`, `auth`, `token` or
   `jwt`, or starting or ending with `sid`. The full pattern is `_SESSION` in the code.
2. Leave out names with `xsrf` or `csrf`. Angular must read those with a script, so `HttpOnly` would
   break it.
3. None left -> not applicable. This is a guess from the name, so a session cookie called `x` is missed.
4. Any without `httponly` -> fail, medium. Otherwise pass.

**In .NET.** Both patterns work unchanged with `RegexOptions.IgnoreCase`. Add
`RegexOptions.CultureInvariant`, because in Turkish the capital of `i` is not `I`.

**Test your port.** `PHPSESSID=1` -> fail. `PHPSESSID=1; httponly` -> pass. `XSRF-TOKEN=1` -> not applicable.

**Read up.** [Lab: stealing cookies with XSS](https://portswigger.net/web-security/cross-site-scripting/exploiting/lab-stealing-cookies),
[OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

### PF-WEB-022: Cookies say when other sites may trigger them

**Concept.** Another site can make your visitor's browser send a request to yours, such as a hidden form
that changes an email address. If the session cookie goes along, your app thinks the visitor did it.
This is cross-site request forgery (CSRF). `SameSite` tells the browser when to leave the cookie out.

**How it works**

1. `samesite` must be `lax`, `strict` or `none` on every cookie. Missing or unknown -> fail, low.
2. `none` without `secure` -> fail, low, because browsers reject that cookie.
3. Otherwise pass.

**In .NET.** Plain comparisons. In your own ASP.NET Core apps, `SameSite` helps, and antiforgery tokens
are the main defence.

**Test your port.** `a=1` -> fail. `a=1; SameSite=None` -> fail. `a=1; SameSite=None; Secure` -> pass.

**Read up.** [CSRF, with labs](https://portswigger.net/web-security/csrf),
[SameSite in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/security/samesite).

## CORS

Code: `postureforge/web/checks/cors.py`

### PF-WEB-030: Unknown sites cannot read responses

**Concept.** Browsers let any site send requests to yours, but not read the answers. CORS is how a server
gives permission to read. Some servers copy back whatever `Origin` they receive and also allow
cookies. Then any site your visitor opens can read their private data from yours.

**How it works**

1. Request each page twice, with `Origin: https://postureforge-test.example` and with `Origin: null`.
   `.example` is reserved, so it can never be a real site. `null` matters because an attacker can
   produce it with a sandboxed frame.
2. Read `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials`.
3. The same origin comes back and credentials are exactly `true` -> fail, high.
4. The same origin comes back without credentials -> fail, low.
5. Otherwise, if any request failed -> not tested.
6. `*` -> pass, with the pages as evidence. Browsers never combine `*` with cookies, so this is fine for
   public content.
7. None of these -> pass.

**In .NET.** Add the header with `request.Headers.Add("Origin", "null")`, as text. CORS is enforced by
browsers, so `HttpClient` can read every response. You are only looking at the permission.

**Test your port.** The weak demo site -> high. A server that sends `*` -> pass with evidence. No answer ->
not tested.

**Read up.** [CORS, with labs](https://portswigger.net/web-security/cors),
[CORS in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/security/cors).

## Page content

Code: `postureforge/web/checks/content.py`

### PF-WEB-040: HTTPS pages do not load or send anything over HTTP

**Concept.** A page on HTTPS that loads a script over HTTP is only as safe as the HTTP part. Someone on
the network can replace the script, and it then controls the page. Browsers block most of this now,
so it also shows up as a broken page.

**How it works**

1. Not applicable without HTTPS or without an HTML page.
2. Look at `script`, `img`, `iframe`, `audio`, `video` and `source` (attribute `src`), `form` (`action`)
   and `link` (`href`).
3. A `link` only counts when its `rel` loads something: `stylesheet`, `preload`, `modulepreload`, `icon`
   or `manifest`. An ordinary `<a>` link does not count.
4. Any address that starts with `http://` -> fail, medium. Otherwise pass.
5. It reads the HTML only. It does not see what scripts load later.

**In .NET.** With AngleSharp, read the attribute with `GetAttribute("src")`, which is what was written. The
`Source` property gives the full address for an image and the written one for a script.

**Test your port.** `<script src="http://cdn.example/a.js">` -> fail. `<a href="http://x.example">` -> pass.
`<script src="//cdn.example/a.js">` -> pass.

**Read up.** [MDN: Mixed content](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Mixed_content).

### PF-WEB-041: Scripts and styles from other sites are integrity checked

**Concept.** A script from a CDN runs with full power over your page. If the CDN is hacked, so are you. This
is a supply chain attack. An `integrity` attribute holds a hash of the file you tested, and the
browser refuses a file that does not match.

**How it works**

1. On each HTML page take `script` tags with `src` and `link` tags with `rel="stylesheet"`.
2. Turn the address into a full one and keep those on another host. A subdomain counts as another host.
3. Any without an `integrity` value -> fail, low. Otherwise pass.
4. It checks that a hash is present, and not that it is right.

**In .NET.** `new Uri(pageUri, address)` resolves `//cdn.example/x.js` too. Use `Uri.TryCreate`, because a
page can contain nonsense. To create such a hash yourself, use `SHA384.HashData` and
`Convert.ToBase64String`.

**Test your port.** `<script src="//cdn.example/a.js" integrity="sha384-x">` -> pass. The same without
`integrity` -> fail. `<script src="/b.js">` -> pass.

**Read up.** [MDN: Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Subresource_Integrity).
