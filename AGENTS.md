# Development instructions

- Start with `make help` and `make info`. Use `make setup` to prepare pinned tools and dependencies.
- Run `make check`, `make test`, and `make build` in the checkout. These gates use offline containers.
- Edit Node dependencies through `make exec app=<name> write=1 network=bridge command='pnpm add <pkg> --lockfile-only --ignore-scripts'`. Use `package=<name>` for a library and `-w` for root pnpm add/remove. Use `prepare=1` before the first setup. Keep managed `toolDependencies` in sync with the accepted release.
- Rust crates share a virtual root Cargo.toml, Cargo.lock, formatter settings and a checkout-local target directory. Use `make exec app=<name> write=1 network=bridge command='cargo add <pkg>'` (or `package=<name>` for a library) for a crate, or `toolchain=rust` for root Cargo commands in mixed projects.
- Run `make sync` after editing native manifests or .npmrc, then `make setup` to refresh dependencies and readiness.
- Use `make add-app`, `make add-package`, `make register`, `make sync`, `make update`, and `make recover` to manage components and environment updates.
- Set `DEVKIT_PREVIEW_URL_TEMPLATE` in the checkout's root `.env` for a preview reverse proxy. To share the template from the checkout on branch `next`, run `git config --local devkit.previewSourceBranch next` once in this clone.
- In non-interactive Worktrunk sessions (including agent PTY runners), pass `--yes` (`wt switch --create --no-cd --yes <branch>`, `wt remove --foreground --yes <branch>`, or approve hooks once with `wt config approvals add --yes`) to avoid interactive hook prompts.
- Keep application and shared code in `apps/` and `packages/`. The root `Makefile` and `compose.yaml` belong to this project. See [.devkit/runtime/GUIDE.md](.devkit/runtime/GUIDE.md) for command details.
