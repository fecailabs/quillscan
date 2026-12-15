# Contributing to quillscan

Add checks by implementing `engine.Check` in `internal/checks` and registering them in `checks.Default()`. Keep logic pure and covered by `go test`, use only the standard library, and write clear, imperative commit messages.
