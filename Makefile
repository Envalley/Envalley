# A Hub delivery spans the entire invocation, including DevKit's final snapshot.
override deliver :=
ifeq ($(or $(value app),hub),hub)
ifeq ($(value package),)
override deliver := $(filter build,$(MAKECMDGOALS))
endif
endif

ifeq ($(deliver),)
include mk/components.mk
else
.PHONY: $(MAKECMDGOALS) deliver-hub
$(MAKECMDGOALS): deliver-hub
	@:

deliver-hub: export ENVALLEY_GOALS := $(value MAKECMDGOALS)
deliver-hub:
	@test ! -L dist || { echo "Refusing a symlinked dist directory" >&2; exit 1; }
	@rm -f -- dist/envalley-hub
	@$(MAKE) --no-print-directory -f mk/components.mk -- $$ENVALLEY_GOALS
	@set -e; mkdir -p dist; \
	  tmp=$$(mktemp dist/.envalley-hub.XXXXXXXX); \
	  trap 'rm -f -- "$$tmp"' EXIT; \
	  install -m 755 target/debug/app-hub "$$tmp"; \
	  mv -T -- "$$tmp" dist/envalley-hub
endif
