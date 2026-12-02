# Contributing

Bug reports and small fixes are welcome.

1. Open an issue first for anything bigger than a bug fix.
2. `go build ./...` then `go test ./...`. Windows-only code paths are covered by CI.
3. Add a test with every change. No new dependencies: the tool must stay standard-library only.
4. Keep pull requests focused on one change.
