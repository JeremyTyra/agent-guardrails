from guardrails import Policy, PolicyViolation

tools = {
    "read_file": lambda path: f"contents of {path}",
    "delete_file": lambda path: f"deleted {path}",
    "transfer": lambda amount: f"sent {amount}",
}

policy = Policy(
    deny={"delete_file"},
    max_calls={"read_file": 3},
    validators={"transfer": lambda a: "over limit" if a["amount"] > 100 else None},
)
safe = policy.wrap(tools)

print(safe["read_file"](path="notes.txt"))
for name, kwargs in [("delete_file", {"path": "notes.txt"}), ("transfer", {"amount": 5000})]:
    try:
        safe[name](**kwargs)
    except PolicyViolation as err:
        print("blocked ->", err)
