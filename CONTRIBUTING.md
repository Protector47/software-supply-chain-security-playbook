# Contributing

Contributions that make this playbook more accurate and practical for engineering teams are welcome.

## What to Contribute

- Additional controls in `controls/controls.yaml` with concrete verification steps.
- Language or ecosystem specifics in `guides/` (for example Ruby, Rust, .NET, or Swift).
- New offline checks and unit tests in `supplychain_check/` and `tests/`.
- Corrections to outdated tool flags, schema versions, or framework mappings.

## Style Rules

- Write short, direct sentences in plain AppSec language.
- Do not use em dashes or en dashes as punctuation. Use commas, periods, or parentheses.
- Every control must include a clear `requirement` and a concrete `verify` step that an engineer can run.
- Keep all baselines pinned and safe by default. Never add offensive tooling or exploit recipes.

## Local Checks Before Opening a PR

```bash
python3 -m unittest discover -s tests -v
python3 -m supplychain_check --validate-catalog controls/controls.yaml
python3 -m supplychain_check --scan tests/fixtures/hardened
```

---

Maintained by [Protector47](https://github.com/Protector47) | https://www.protector47.com/
