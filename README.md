# PostureForge

Checks the security posture of systems you own, and explains every finding: why it
matters, how it was tested, how to fix it, and which public standard it comes from.

It checks **web apps** from the outside and reads their **source code**. Cloud and network checks are planned.

## Try it

You need Python 3.11 or newer. Nothing else is installed.

```
pip install -e .
postureforge demo                          # a weak practice site, on your computer only
postureforge scan http://127.0.0.1:8099    # in a second terminal
```

Open the HTML file it saves in `reports/`. Then run `postureforge demo --hardened`, scan
again and compare.

## Scan your own site

Copy `postureforge.example.toml` to `postureforge.toml`, list your site, then run
`postureforge scan my-site`. Addresses on your own computer need no entry.

**Only scan systems you own or have written permission to test.** PostureForge refuses
any site that is not listed, and git ignores the list and the reports because they
describe real weaknesses.

A scan of one page sends roughly 40 to 80 small, read-only requests. It never signs in, submits a form or
guesses a password. A firewall may still notice it. If connections start to drop, slow down
with `--delay 2`.

## Read your app's code

```
postureforge code examples/bookshop/weak     # a practice app with every mistake
postureforge code ../my-app
```

It reads C# and TypeScript on your computer and sends nothing anywhere. It looks for values
pasted into SQL, commands or HTML, endpoints without a permission or owner check, and secrets.
If your app has its own permission check, name it: `--permission-check MyGuard`.

A finding is a place to look, not proof. Read the code there before you change anything.

## Learn from it

```
postureforge checks                 # list every check
postureforge explain PF-WEB-011     # one check in full
```

## Find flaws in the app's own logic (pen testing)

The scan above looks from the outside, without signing in. To find flaws in the app's own
logic — SQL injection, one user reading another user's records, or a role reaching an
endpoint it should not — PostureForge can sign in and probe a **test copy** of your app:

```
postureforge pentest-demo                  # a weak practice app, on your computer only
postureforge pentest                        # reads pentest.toml, in a second terminal
```

Copy `pentest.example.toml` to `pentest.toml` and point it at your test copy. These checks
send attack-shaped requests, so `pentest.toml` must set `active_testing_authorised = true`
and the target must still be loopback or a listed site. **Never run them on a live site.**
git ignores `pentest.toml` because it holds passwords.

Every confirmed flaw is flagged loudly and comes with steps to reproduce it by hand. If the
app signs people in with an emailed code or a passkey, sign in yourself and paste the session
into a `manual` login. No AI service is needed; it is plain Python.

[docs/learn/](docs/learn/README.md) explains how every feature works, and how to rebuild it in .NET.

## What it cannot tell you

A scan looks from the outside, without signing in. Reading code finds places where a check
seems to be missing, but it does not know your rules, so it cannot see a check that is wrong.
The pen tests sign in and probe, but only for the flaws listed above. None of these on its own
proves the app is secure. "Unclear" means a check got no answer, which is not a pass.

## Use it in a build

`postureforge scan <target> --fail-on high`, or the same with `code`, exits with 1 if a finding is high or worse,
and with 2 if the scan could not run.

How it is built, and how to add a check: [docs/DESIGN.md](docs/DESIGN.md).
