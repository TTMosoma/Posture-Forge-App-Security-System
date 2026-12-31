# Pen testing: finding flaws in the app's own logic

The web checks look at a site from the outside, without signing in. They find
missing headers and exposed files, but they cannot tell whether the app lets your
input break a database query, or lets one user read another user's data. These
checks can, because they *sign in and probe*. That is also why they are dangerous:
they send attack-shaped requests, so they must only ever run against a throwaway
test copy of an app you own.

**Where it lives.** The area is `pentest`, run with `postureforge pentest`. The
practice app is `postureforge pentest-demo`. The code is the `postureforge/pentest`
package: the config reader `postureforge/pentest/config.py`, the signed-in
`postureforge/pentest/session.py`, the shared `postureforge/pentest/context.py`,
the practice app `postureforge/pentest/demo.py`, and the checks
`postureforge/pentest/checks/injection.py` and
`postureforge/pentest/checks/access.py`.

**The two safety gates.** `pentest.toml` must say `active_testing_authorised = true`,
and the target must still pass `Scope` (a loopback address, or a site listed in
`postureforge.toml`). The config holds passwords, so git ignores it, like the scan
list. In .NET, treat this as a required `--i-own-this` confirmation plus the same
allowlist you already enforce for scanning.

**How signing in works.** `Session` signs each test user in once and reuses it.
Three ways are built in: `form` posts the fields and keeps the `Set-Cookie` session
cookie; `json` posts JSON and reads a token from the reply, then sends it as
`Authorization: Bearer ...`; and `manual`, where you paste a session you captured
yourself. Use `manual` when the app signs people in a way the tool cannot drive —
an emailed one-time code, a passkey, or any multi-step flow: sign in the real way
in a browser, copy the session cookie or token, and give it to each test user.
In .NET, an `HttpClient` with a `CookieContainer` covers the first; store and
attach the bearer token yourself for the second; for the third, just set the
cookie or header you were handed.

**Red flags and proof.** Every confirmed flaw is shown so it cannot be missed: the
terminal prints a `RED FLAGS` banner and the HTML report a red panel, both counting
the serious findings and marking them as proven rather than guesses. Findings that
need a human look are listed separately and never counted as passes. Each finding
also carries a **See it yourself** list — the exact requests to send, what comes
back, and why that is wrong — so you can reproduce it by hand and learn from it. No
password, token or pasted session is ever written to a report.

---

### PF-PEN-001: User input cannot break out of a database query (SQL injection)

**Concept.** When a query is built by gluing text together — `"... LIKE '%" + q + "%'"`
— your input becomes part of the query itself. A single quote ends the string
early and the rest of your input is read as commands. An attacker can then read,
change or delete any row, whoever it belongs to. The fix is always the same: pass
input as a *parameter*, never as query text.

**How it works.**
1. For each input you list, send a harmless value (`az`) and read the reply.
2. Send the same value with one quote added (`az'`) and read that reply.
3. Compare them. If the quoted value makes a *database error* appear that the
   harmless value did not — phrases like `unclosed quotation mark` or
   `syntax error` — then the quote reached the database as code. That is injection.
4. A reply that jumps from a normal status to a 500 only when the quote is added
   counts as a strong signal too.
5. It never sends a payload that writes or deletes. One quote is enough to prove
   the flaw and is safe to send.

**In .NET.** Reproduce the weakness with a string-built `SqlCommand.CommandText`
and watch it throw `SqlException`. Fix it with parameters
(`cmd.Parameters.AddWithValue("@q", ...)`) or, better, EF Core LINQ
(`db.Orders.Where(o => o.Item.Contains(q))`), which parameterises for you. The
detector itself is just two HTTP requests and a substring search over the reply
text — no database library needed. Keep internal errors off the page as well,
so a real attacker gets no feedback.

**Test your port.** Against the weak practice app, `q=az` returns matches and
`q=az'` returns a 500 carrying `sqlite3.OperationalError`: your port must report
this point as failed, critical. Against the hardened app, `q=az'` returns 200 with
no matches (the quote is treated as an ordinary character): your port must pass.

**Read up.**
- OWASP ASVS 5.0 §1.2.4 — parameterised queries
- OWASP Top 10:2025 A05 — Injection
- OWASP WSTG-INPV-05 — Testing for SQL Injection
- CWE-89 — SQL Injection
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

---

### PF-PEN-010: One user cannot open another user's records

**Concept.** A page returns a record by its id — `/api/orders/1` — and checks only
that you are *signed in*, not that the record is *yours*. Any signed-in user can
change the id and read someone else's record. This is called IDOR (or BOLA), and
it is the most common serious web flaw: it leaks private data with nothing more
than a changed number. The fix is to check, on the server, that the signed-in
user owns the exact record — never trust an id from the browser as proof.

**How it works.**
1. Sign in as each test user you listed (needs at least two).
2. For each record, sign in as its stated owner and read it. Confirm the owner's
   own marker text is in the reply. If the owner cannot even read it, skip — the
   test would be unreliable.
3. Now ask for the same record as every *other* user.
4. If another user gets the record back (an OK status and the owner's marker), the
   server handed over data that was not theirs. That is the flaw.
5. The marker is a piece of text that appears only in the owner's data, so a leak
   is unmistakable and the check never needs to print the data itself.

**In .NET.** This is server-side authorization. In ASP.NET Core, load the record
then compare ownership before returning it:
`if (order.OwnerId != User.GetId()) return Forbid();`, or enforce it in the query
(`Where(o => o.OwnerId == userId)`). A resource-based `AuthorizationHandler` is the
tidy way. The detector is the same two sign-ins and a GET; the behaviour under test
is entirely on the server, so `[Authorize]` alone (signed-in, but no ownership
check) is exactly the weakness.

**Test your port.** Against the weak practice app, Bob can open `/api/orders/1`
(Alice's), so your port must report this failed, high. Against the hardened app,
Bob gets 403 and only Alice can read it: your port must pass. With only one test
user, it should report "not applicable", not a pass.

**Read up.**
- OWASP ASVS 5.0 §8.2.2 and §8.3.1 — object-level access, enforced server-side
- OWASP Top 10:2025 A01 — Broken Access Control
- OWASP WSTG-ATHZ-04 — Insecure Direct Object References
- CWE-639 — Authorization Bypass Through User-Controlled Key
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

---

### PF-PEN-011: A role cannot reach an endpoint meant for others

**Concept.** PF-PEN-010 asks whether one user can reach *another user's* record.
This asks a different question: whether a *role* can reach an endpoint it should not
touch at all. Screens routinely hide a page from a role while the endpoint behind it
still answers — so a resident who is only meant to see their own details calls the
address the staff page uses and gets the whole list. Hiding a button is not access
control; the check has to be on the server, inside the endpoint.

**How it works.**
1. For each endpoint you list, sign in as the role you say should be refused.
2. Request the endpoint.
3. If it answers with data (a 2xx/3xx status, and your marker text if you gave one)
   instead of refusing with 401, 403 or 404, that role is reaching something it
   should not. Flag it.
4. You tell the tool which role should be refused and where, because only you know
   your app's rules — it cannot guess them.

**In .NET.** This is function-level (endpoint) authorization. In ASP.NET Core,
protect the endpoint itself — `.RequireAuthorization("CanReadPeople")` or an
`[Authorize(Policy = ...)]` attribute on the handler — not just the Angular route
that normally calls it. The detector is one sign-in and one GET per endpoint; the
weakness is entirely that the endpoint trusts the caller because the UI usually
hides it.

**Test your port.** Against the weak practice app, an ordinary user (`alice`) can
GET `/api/all-orders` and see everyone's orders: your port must report this failed,
high. Against the hardened app she gets 403: your port must pass.

**Read up.**
- OWASP ASVS 5.0 §8.2.2 and §8.3.1 — function-level access, enforced server-side
- OWASP Top 10:2025 A01 — Broken Access Control
- OWASP WSTG-ATHZ-02 — Bypassing Authorization Schema
- CWE-285 — Improper Authorization
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

---

### Not yet covered

These are deliberate gaps, worth a line so you know what the checks do *not* prove:

These active checks all read data and compare what came back. That shape catches
*read* access flaws and injection well, and misses whole classes of flaw that need
to change state, reason about a workflow, or know your rules in detail. Be plain
with yourself about the gaps:

- **Blind injection** (no error shown): would need timing or true/false comparisons.
- **POST and JSON-body inputs**: only query-string inputs are probed so far.
- **Write-side access** — whether a user can *change or delete* something that is not
  theirs (end a role, edit a record). The checks only read, so they cannot prove a
  write flaw without risking real damage.
- **Account and sign-in logic** — taking over another account by changing an email,
  guessing codes, or re-using a token. These are specific to how your app signs
  people in and cannot be found by a general probe.
- **Privilege escalation through a write** — inviting or granting someone more access
  than you hold, or widening a scope by sending it twice. Catching this needs to know
  your permission model, not just send a request.
- **Time- and state-dependent flaws** — a former owner still seeing a sold unit, say.
  Proving these needs a change over time, which a single run cannot set up.
- **Anything behind a sign-in the tool cannot drive** unless you supply the session
  yourself with a `manual` login.

A clean pen-test run is not a clean bill of health. Reading the code by hand still
finds flaws no general tool can, which is why PostureForge also has a code-reading
area, and why serious apps get a human review as well.
