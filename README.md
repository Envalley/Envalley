# envalley

Accepted development environment: Devkit 0.6.0.

```sh
make setup
make check
make test
make build
```

## Components

- `apps/hub` — Rust application.

Start development with `make dev app=hub`. `make info` shows readiness, leased ports and preview URLs; `make down` stops the project stack and preserves data volumes.

Application source, the root Makefile and `compose.yaml` belong to this project. Shared code lives in `packages/` and is consumed through its native public interfaces. See [.devkit/runtime/GUIDE.md](.devkit/runtime/GUIDE.md) for daily commands, ownership boundaries, dependency workflows and library packaging.

Use `make add-app`, `make add-package`, `make register`, and `make update to=VERSION` to register components or explicitly accept an environment update (see the [Devkit documentation](https://github.com/docouno/devkit/blob/v0.6.0/README.md)). A newer external CLI does not update this project's accepted environment automatically.
