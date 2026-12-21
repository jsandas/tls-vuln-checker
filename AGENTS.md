# Coding Standards for tls-vuln-checker

This file specifies the coding standards and required checks for agents and contributors working on this repository.

## Required Checks for Agents

Before completing changes, agents must run:

```bash
make quality    # Runs fmt-check, go-mod-tidy, and golangci-lint
make security   # Runs gosec ./...
```

Both commands must pass.

## Formatting & Imports

- **gofmt**: Code must be formatted with `gofmt -s` (checked by `make fmt-check`; fix with `make fmt`).
- **goimports**: Enabled in `.golangci.yml` with local prefix `github.com/jsandas/tls-vuln-checker/v2`.

## Linters Enabled (`golangci-lint`)

The following linters are enabled in `.golangci.yml` and must pass:

- **errcheck**: Ensures all errors and type assertions (`check-type-assertions: true`) are checked and handled
- **govet**: Runs `go vet` to find suspicious constructs
- **ineffassign**: Detects ineffectual assignments
- **staticcheck**: High-confidence static analysis checks
- **unused**: Finds unused constants, variables, functions, and types
- **revive**: Fast, configurable Go linter (`exported` rule disabled)

## Security Scanning

Security scanning is run separately from `golangci-lint` via `gosec ./...` (`make security`). Intentional TLS-scanner exceptions (such as `InsecureSkipVerify` or legacy cipher suites) should use targeted `//gosec:disable` or `#nosec` justifications where needed.

## Exclusions

- **Presets**: `std-error-handling`, `common-false-positives`
- **Test files (`*_test.go`)**: `errcheck` is disabled

## Best Practices

When writing code for this project:

1. **Error Handling**: Check and handle errors and type assertions explicitly
2. **Static Analysis**: Keep code clean under `govet`, `ineffassign`, `staticcheck`, `unused`, and `revive`
3. **Formatting & Imports**: Run `gofmt -s` and group local imports under `github.com/jsandas/tls-vuln-checker/v2`
4. **Module Hygiene**: Keep `go.mod` and `go.sum` tidy (`go mod tidy`)
5. **Security**: Address `gosec` findings and justify any intentional scanner exceptions

## Commands

```bash
make quality         # Run fmt-check, go-mod-tidy, and lint
make security        # Run gosec ./...
make lint            # Run golangci-lint (requires installation)
make lint-install    # Install golangci-lint and run linting
make fmt             # Format code with gofmt -s -w .
make test-unit       # Run unit tests
```
