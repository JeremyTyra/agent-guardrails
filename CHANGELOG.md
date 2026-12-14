## 0.2.0
- Fix: README rendered a stray character instead of closing backticks.
- Fix: a validator or approver that raised an exception propagated out of check(); it now denies the call (fail closed).
- Fix: validators received the live args dict and could mutate what the tool later saw; they now get a copy.
- Fix: wrap() only supported keyword calls; positional arguments are now bound and checked.
- Add: thread-safe budget accounting, Policy.reset().
- Add: ruff lint in CI.

## 0.1.0
- Initial release.
