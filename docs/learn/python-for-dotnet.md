# Python for a C# reader

Only what this code uses.

| Python | C# equivalent | Note |
|---|---|---|
| Indentation | `{ }` | The indented lines are the block |
| `def f(x: int) -> str:` | `string F(int x)` | Types are hints. Python does not enforce them |
| `None`, `x is None` | `null`, `x is null` | |
| `@dataclass(frozen=True)` | `record` | Fields only, cannot be changed afterwards |
| `@property` | `string Name => ...` | |
| `@check(id=..., ...)` above a function | An attribute, or a registration call | A decorator is code that runs when the file loads, and receives the function |
| `[c.name for c in cookies if test(c)]` | `cookies.Where(Test).Select(c => c.Name).ToList()` | List comprehension |
| `{k: v for ...}` | `.ToDictionary(...)` | |
| `any(...)`, `all(...)` | `.Any(...)`, `.All(...)` | |
| `next((x for ...), None)` | `.FirstOrDefault(...)` | |
| `f"{url}: {x}"` | `$"{url}: {x}"` | |
| `r"\d+"` | `@"\d+"` | Backslashes are kept as they are |
| `a or b` | `string.IsNullOrEmpty(a) ? b : a` | Gives `b` when `a` is null, empty or zero. `??` only covers null |
| `if items:` | `if (items.Count > 0)` | Empty lists and strings count as false |
| `if x := f():` | `if (F() is { } x)` | Assigns and tests at once |
| `pair, *rest = parts` | `var pair = parts[0]; var rest = parts[1..];` | |
| `A & B` on sets | `a.Intersect(b)` | The code tests if two sets overlap |
| `list(dict.fromkeys(items))` | `.Distinct().ToList()` | Removes duplicates and keeps the order |
| `try / except X as e / else / finally` | `try / catch (X e) / finally` | `else` runs when nothing was thrown |
| `raise X(...) from error` | `throw new X(..., innerException)` | |
| `with open(...) as f:` | `using var f = ...` | |
| `lambda r: -r.severity` | `r => -r.Severity` | |

## Regular expressions: three traps

Most patterns copy over unchanged, with these exceptions:

- **`\Z`**. In Python it means the very end of the text. In .NET `\Z` also accepts a final
  line break, and `\z` is the very end. Write `\z` for a Python `\Z`.
- **`re.MULTILINE`** is `RegexOptions.Multiline`. The name is right. `Singleline` is a different
  option, which lets `.` match line breaks.
- **Time limits**. The text comes from a site you do not control, and some patterns can become
  very slow on hostile input. .NET lets you pass a `matchTimeout`, so use it. Python's built-in
  module cannot do this. Count a timeout as "not tested".

## Async

The Python code waits for each request before it sends the next, on purpose, to be gentle on
the server. In .NET network calls are `async`, so use `await`, but do not start all checks
together with `Task.WhenAll`.
