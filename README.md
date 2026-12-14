# agent-guardrails

Deterministic policy enforcement for AI agent tool calls. Don't rely on a prompt to keep an agent from doing something dangerous; enforce it in code, between the model and your tools.

## Usage

```python
from guardrails import Policy, PolicyViolation

policy = Policy(
    deny={"delete_file"},
    max_calls={"read_file": 3},
    validators={"transfer": lambda a: "over limit" if a["amount"] > 100 else None},
    require_approval={"send_email"},
    approver=lambda tool, args: input(f"Allow {tool}{args}? [y/N] ") == "y",
)
safe_tools = policy.wrap(tools)   # same names, guarded callables
```

A blocked call raises `PolicyViolation` with a reason you can return to the model so it can adapt.

## Evaluation order

1. **deny**: always blocks
2. **allow-list**: if set, anything not listed is blocked
3. **budgets**: per-tool (`max_calls`) and overall (`max_total_calls`)
4. **validators**: `args -> error message or None`
5. **approval**: human or automated gate for sensitive tools

## Design notes

- **Fail closed**: a tool that requires approval with no approver configured is blocked.
- **Blocked calls don't spend budget**: only fully allowed calls count.
- **Framework-agnostic**: guards plain callables, so it works under any agent loop.
- **Fail closed on errors**: a validator or approver that raises denies the call. Validators receive a copy of the arguments.
- **Thread-safe budgets**: checks are serialized with a lock; `policy.reset()` clears counters between conversations.
- **Positional and keyword calls** are both checked by `wrap()`.
- **Zero dependencies**.

Pairs well with [agent-evals](https://github.com/JeremyTyra/agent-evals) (assert an agent never calls a forbidden tool) and [mcp-stdio-server](https://github.com/JeremyTyra/mcp-stdio-server).

## Develop

```bash
pip install -e . pytest
pytest
```

## License

MIT
