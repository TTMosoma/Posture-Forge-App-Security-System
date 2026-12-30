# Headers

Code for this chapter: `postureforge/web/checks/headers.py`

A server can send headers that switch on protections in the browser. They do not fix a hole in
your app. They limit what an attacker can do with one.

Two things hold for the whole chapter:

- A header can be sent twice, and browsers have a rule for each one about which copy counts. The
  checks follow the browser's rule, or they would report something that does not happen.
- "Page" means the start page and any listed `paths`. "HTML page" means its `Content-Type`
  contains `html`. If there is no HTML page, checks 011 and 013 to 016 are not applicable.

### PF-WEB-010: HSTS tells browsers to insist on HTTPS

**Concept.** You type `example.com`, and the first request may go over plain HTTP before the site
redirects you. Someone on the same network can answer it first and keep you on HTTP (SSL
stripping). With HSTS a browser that has visited once uses HTTPS by itself from then on.

**How it works**

1. Not applicable if the site is not on HTTPS, because browsers ignore HSTS there.
2. On each page read `Strict-Transport-Security`. If it was sent twice, use the first.
3. Find the number after `max-age=`, with or without a quote.
4. Header missing, or age 0 (which switches HSTS off) -> fail, medium.
5. Age below 31,536,000 seconds (a year), or no `includeSubDomains` -> fail, low.
6. Otherwise pass.

**In .NET.** Read the raw value and use a regular expression. Parse the number with
`long.TryParse`, because a site can send a number too big for an `int`. In your own apps,
`UseHsts()` defaults to 30 days, which this check calls weak.

**Test your port.** `max-age=31536000; includeSubDomains` -> pass. `max-age=0` -> medium.
`max-age=600; includeSubDomains` -> low. `max-age=31536000` -> low.

**Read up.** [MDN: Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security),
[Enforce HTTPS in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/security/enforcing-ssl).

### PF-WEB-011: A Content-Security-Policy limits what the page can run

Also in `postureforge/web/csp.py`, which reads the policy.

**Concept.** In cross-site scripting, an attacker gets their own script onto your page, for example
through a comment field. The browser cannot tell it from yours. A policy lists which scripts may
run, so the injected one is blocked. It is a second line of defence: you still have to encode output.

**How it works**

1. Collect every policy, from the header and from `<meta http-equiv>` tags. One header can hold
   several, separated by commas.
2. Split a policy on `;`. The first word is the directive, the rest are its sources. If a directive
   appears twice, the first counts.
3. No policy on a page -> fail, medium. `Content-Security-Policy-Report-Only` blocks nothing, so it
   does not count, but the evidence mentions it.
4. Look for gaps in each policy. `script-src` falls back to `default-src` when it is missing:
   - neither is set, so scripts are not restricted
   - `'unsafe-inline'`, unless there is a nonce or hash, because browsers then ignore it
   - `*`, `http:`, `https:` or `data:` as a source, unless there is a nonce or hash together with
     `'strict-dynamic'`
   - `'unsafe-eval'`
   - `object-src` (or `default-src`) is not exactly `'none'`
   - `base-uri` is not exactly `'none'` or `'self'`. It has no fallback.
5. With several policies, a script must be allowed by all of them. So a gap only counts if every
   policy has it.
6. Any gap left -> fail, low. None -> pass.

**In .NET.** A policy fits in a `Dictionary<string, string[]>`. Use `TryAdd`, which keeps the first
value. Split on whitespace with `Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)`.
Step 5 is an intersection of the gap lists.

**Test your port**

- `default-src 'self' 'unsafe-inline'` -> low
- `script-src 'nonce-a' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'`
  -> pass, although it looks loose
- The same text as report-only -> medium
- `script-src *; object-src 'none'; base-uri 'none'` -> low. Send it together with the nonce policy ->
  pass

**Read up.** [MDN: CSP](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP),
[Lab: a policy that can be bypassed](https://portswigger.net/web-security/cross-site-scripting/content-security-policy/lab-csp-bypass).

### PF-WEB-012: Browsers may not guess file types

**Concept.** A browser may look at the contents of a file and decide it is something other than the
server said. If visitors can upload files, a "text file" could then run as a script on your site.
`nosniff` tells the browser to believe the `Content-Type`.

**How it works**

1. On each page read `X-Content-Type-Options`.
2. Take the part before the first comma, trim it and compare with `nosniff`, ignoring case.
3. Different or missing on any page -> fail, low. Otherwise pass.

**In .NET.** The simplest check, so a good first one. Compare with
`StringComparison.OrdinalIgnoreCase`.

**Test your port.** `nosniff` -> pass. `NoSniff` -> pass. No header -> fail.

**Read up.** [MDN: X-Content-Type-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Content-Type-Options).

### PF-WEB-013: Addresses do not leak to other sites

**Concept.** When you follow a link, the browser can tell the next site which address you came from.
If that address is `/reset?token=abc`, the other site now has the token.

**How it works**

1. On each HTML page collect the `Referrer-Policy` header values and then the
   `<meta name="referrer">` tags. Split on commas.
2. Go through them from the end and take the first value the browser knows. Browsers skip unknown
   values, so a site can list a new policy after an old one.
3. None found -> fail, because it depends on the browser's default.
4. `unsafe-url` or `no-referrer-when-downgrade` -> fail, because both send the full address to other
   HTTPS sites. All failures are low.
5. Otherwise pass. The known values are in the code.

**In .NET.** `LastOrDefault(known.Contains)` on the list, with a `HashSet<string>`.

**Test your port.** `unsafe-url` -> fail. `no-referrer, strict-origin` -> pass.
`no-referrer, made-up` -> pass, using `no-referrer`.

**Read up.** [MDN: Referrer-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy).

### PF-WEB-014: Other sites cannot frame the page

**Concept.** An attacker loads your page in an invisible frame on top of a harmless one. The visitor
thinks they click "Play" and really click "Delete account" on your site, where they are signed in.
This is clickjacking.

**How it works**

1. On each HTML page look for `frame-ancestors` in the policy **headers**. Browsers ignore it in a
   meta tag, so it does not count there.
2. If it is there, `X-Frame-Options` is ignored, as browsers do. If every policy that has the
   directive allows `*`, `http:` or `https:` -> fail, medium.
3. If it is not there, but `X-Frame-Options` is `DENY` or `SAMEORIGIN` -> fail, info. It works, but it
   is the older way.
4. Neither -> fail, medium. Otherwise pass.

**In .NET.** Reuse the policy reader from 011, but give it only the headers. Keep the two sources
apart in your design, or this check will be wrong.

**Test your port.** `frame-ancestors 'self'` -> pass. `frame-ancestors *` -> medium.
`X-Frame-Options: DENY` -> info. `X-Frame-Options: ALLOWALL` -> medium. `frame-ancestors 'none'` in a
meta tag -> medium.

**Read up.** [Clickjacking, with labs](https://portswigger.net/web-security/clickjacking),
[OWASP Clickjacking Defense](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html).

### PF-WEB-015: Other sites cannot hold on to the page's window

**Concept.** A site that opens yours in a new window can keep a reference to that window. It cannot
read your page, but it can send the window to a fake login page later, while the visitor still
thinks it is you.

**How it works**

1. On each HTML page read `Cross-Origin-Opener-Policy`, up to the first `;`.
2. `same-origin`, `same-origin-allow-popups` or `noopener-allow-popups` on every page -> pass.
3. Anything else -> fail, info.

**In .NET.** The same shape as 012. If you see the pattern repeat, move it into a helper.

**Test your port.** `same-origin` -> pass. `unsafe-none` -> fail. `same-origin; report-to="x"` -> pass.

**Read up.** [MDN: Cross-Origin-Opener-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy).

### PF-WEB-016: Unused browser features are switched off

**Concept.** A script on your page can ask for the camera, microphone or location in your site's name,
and visitors trust your name. If you do not use a feature, switch it off for everyone, including a
script that was hijacked.

**How it works**

1. On each HTML page check that `Permissions-Policy` was sent and is not empty.
2. Missing on any page -> fail, info. Otherwise pass.
3. It does not judge the contents, so a policy that allows everything also passes.

**In .NET.** The same shape as 012. Reading the contents would be a good extension of your own.

**Test your port.** `geolocation=()` -> pass. No header -> fail.

**Read up.** [MDN: Permissions Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Permissions_Policy).

### PF-WEB-017: Software versions are not advertised

**Concept.** Known holes are listed by version number. A site that says `PHP/7.2.0` lets an attacker
search for "PHP 7.2.0 exploit" and find sites like yours in bulk. Hiding the number slows them
down. Updating is what fixes it.

**How it works**

1. Look at every response, including redirects.
2. `Server` counts only with a slash followed by a digit. `nginx` alone is fine.
3. `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version` and `X-Generator` count with any value.
4. On HTML pages, `<meta name="generator">` counts if it contains a digit.
5. Anything found -> fail, low, without duplicates. Otherwise pass.

**In .NET.** Read `Server` through `NonValidated` as text. In your own ASP.NET Core app, Kestrel sends
`Server: Kestrel` until you set `AddServerHeader = false`. IIS adds headers of its own.

**Test your port.** `Server: nginx` -> pass. `Server: nginx/1.18.0` -> fail. `X-Powered-By: ASP.NET` ->
fail.

**Read up.** [WSTG: Fingerprint Web Server](https://wstg.owasp.org/latest/),
[OWASP HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html).
