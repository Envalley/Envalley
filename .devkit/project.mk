# Managed component registration.
DEVKIT_REGISTERED_APPS := hub web
DEVKIT_REGISTERED_PACKAGES := 
DEVKIT_DESKTOP_APPS := 
setup-hub: setup-rust-workspace
setup-web: setup-node-workspace
DEVKIT_EXPECTED_PLAN := 6562d1a622ffa4437fb5ccdeabb81a035b88bc889d855be9de9b22be5eabed9f
