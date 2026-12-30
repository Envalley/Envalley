include .devkit/runtime/devkit.mk

# Cargo consumes the current Vite output, including when Web starts Hub.
check-hub test-hub build-hub dev-hub dev-web: build-web

.PHONY: check-tracked
check: check-tracked
check-tracked:
	@files=$$(git ls-files --cached --ignored --exclude-from=.gitignore) && \
	  { test -z "$$files" || { echo "Remove ignored files from the Git index" >&2; exit 1; }; }
