# Contributing to SENTINEL API

Thanks for helping. This project is small on purpose, so a good change is usually a small one.

## Quick start

```
git clone https://github.com/vivin-rbs/sentinel-api
cd sentinel-api
cp .env.example .env     # then put real random tokens in it
cargo test
```

Before you open a pull request, run the same checks CI runs:

```
cargo fmt --all
cargo check
cargo test
cargo clippy --all-targets -- -D warnings
```

## What makes a good pull request

- One change per pull request, with a clear title.
- Tests for new behavior. For anything on the security path, add a test that proves a bad request is denied and never reaches the upstream.
- No new dependency unless it clearly earns its place.
- Update the README if behavior or configuration changes.

## Ground rules for the security path

The gateway must fail closed. If you are unsure whether a request is allowed, it is not. Please do not add a way for a caller to choose the upstream, forward caller credentials upstream, or skip the policy check.

## Finding something to work on

Look for issues labeled `good first issue`. The roadmap in the README lists bigger ideas. Open an issue first for anything large so we can agree on the approach.

## Reporting a security problem

Do not open a public issue. Follow SECURITY.md instead.

## License

By contributing you agree that your work is released under the MIT license in this repository.
