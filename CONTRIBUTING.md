# Contributing

Bug reports, gateway recipes and test cases are all welcome. For anything large, open
an issue first so that we can agree on the approach.

## Set up

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r core/requirements.txt pytest lupa
python -m pytest tests -q
```

## Good first contributions

- **Labelled cases for Channel Monitor:** add lines to
  `proxy/benchmarks/channel_cases.jsonl`. Honest failures matter as much as shortcuts.
- **A recipe for your gateway:** copy a folder in `integrations/`.

## Rules for changes

- **Fail closed.** An error must never turn into `VERIFIED`, and `verify()` never raises.
- **Shadow stays the default.** A new check must be able to log without blocking.
- **No content in logs,** only verdicts, hashes and agent IDs.
- **Change the contract everywhere.** A change to the result also updates
  `spec/verification-core.md` and the wrappers.
- **Add a test that fails without your change.**
- The proxy and sidecar use only the standard library and `cryptography`.

Every pull request needs an approving review from the maintainers. Report security
problems privately: see [SECURITY.md](SECURITY.md).

By contributing you agree that your work is released under the [MIT licence](LICENSE).
