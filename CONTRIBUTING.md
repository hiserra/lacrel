# Contributing

Thanks for helping. A few rules keep the evidence format trustworthy.

- **Test first.** Every behaviour change lands with a test that failed before it.
- **Golden fixtures pin the format.** If `tests/test_store_package.py::test_golden`
  fails, you changed the bytes of a package. That is a format change: say so in
  the pull request. Regenerate with `UPDATE_GOLDEN=1 pytest tests/test_store_package.py::test_golden`
  only when the change is intended.
- **Fictional data only.** No real personal data or PHI in code, fixtures,
  issues, or pull requests.
- **Dependencies.** Runtime dependencies are limited to `click`, `pydantic`,
  `rfc8785`, and `sigstore`. Nothing AGPL, BSL, or PolyForm. Propose a new
  dependency in an issue first.
- **Sign-off.** Commits carry a `Signed-off-by:` line (`git commit -s`), the
  Developer Certificate of Origin.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[test]'
.venv/bin/pytest
```

`scripts/make_litellm_fixture.py` regenerates the LiteLLM fixture. It needs
`litellm` in a separate venv; litellm is not a dependency of this package.
