# Contributing to Envalley

- Work from the checkout root. Read the [build instructions](README.md#build-from-a-clean-checkout), then run `make help` and `make info`. Copy the pinned Unica archive before `make setup`.
- Keep the Rust Hub in `apps/hub` and the React client in `apps/web`. Update both consumers of the status fixture in `fixtures/` when its contract changes. Replace superseded interfaces outright.
- Use the pinned containers. For dependency changes run `make exec app=hub write=1 network=bridge command='cargo add NAME'` or `make exec app=web write=1 network=bridge command='pnpm add NAME --lockfile-only --ignore-scripts'`. Follow manifest changes with `make sync` and `make setup`. Leave managed DevKit files to its CLI.
- Use `make fix` for formatting and `make check test build` for verification. Run the relevant [runtime checks](docs/verification.md) for delivery, storage and Web changes.
- Use separate, non-nested Worktrunk checkouts for parallel work. Pass `--yes` for non-interactive Worktrunk hooks. Use `make info json=1` for assigned ports. Keep local data, archives, build output and environment files out of Git.
