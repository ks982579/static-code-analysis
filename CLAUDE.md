# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
cargo build                          # build
cargo build --release                # release build
cargo test                           # all tests (unit + integration)
cargo test --test integration_test   # integration tests only
cargo test <test_name> -- --nocapture  # single test with stdout
cargo clippy                         # lint
cargo run --bin sca -- --file tests/fixtures/sql_injection.cs --method Search .
cargo run --bin sca -- --file tests/fixtures/sql_injection.cs --method Search . --format json
cargo run --bin sca -- --file <file> --method <method> [PROJECT_ROOT] --verbose
```

## Architecture

The tool is a Rust-based inter-procedural taint analysis engine for C# codebases. It traces user-controlled parameters from MVC endpoint entry points through the call graph to dangerous sinks.

**Pipeline:**
1. Walk all `.cs` files under project root (`walkdir`) → parse each into `SourceFile` (AST)
2. Build `MethodIndex`: `(class, method) → MethodLocation`, plus a `by_name` fallback index
3. Find the entry method candidate(s) by `--file` + `--method` + optional `--class`
4. Seed `TaintState`: entry parameters are tainted; class field types go into `var_types`
5. Walk statements with a worklist; propagate taint, detect sinks, follow callees recursively
6. Report findings via `ColoredReporter` or `JsonReporter`

**Critical seam — `lexer_adapter.rs`:** The ONLY file that imports `tree_sitter::*`. Everything else uses AST types from `parser/csharp/ast.rs`. Swapping the parser library means only touching this one file.

**Sink patterns are static data, not logic.** `sinks/{sql,xss,redirect,command,ssrf}.rs` are each a `Vec<SinkPattern>`. `SinkRegistry::default_csharp()` aggregates them all. Adding a new sink = adding a row to a data table. Same design for `sanitizers/builtins.rs`.

**Receiver type resolution:** When checking if a method call hits a sink, the analyzer needs the *type* of the receiver (e.g., `cmd` is a `SqlCommand`). This comes from `TaintState.var_types`, populated when `var x = new T(...)` is seen or from class field declarations seeded at analysis start. `infer_receiver_type()` in `analyzer/mod.rs` does this lookup.

**Taint propagation rules:**
- `BinaryOp(Add)` / `Interpolation`: tainted if any operand tainted (string concat — primary SQL injection vector)
- `If` branches: states are merged after both branches with union semantics (taint in either → tainted)
- Unknown callees with tainted args: conservatively marked tainted
- `MAX_DEPTH = 10` and a call stack prevent cycles in recursive calls

**Known limitations (shallow receiver type inference):** Method chain returns (e.g., `factory.CreateClient()`) get no type. Only direct `new T(...)` and class field declarations populate `var_types`. See retro at `.docs/0001-init/retro.md` for more.

## Key Files

| File | Role |
|------|------|
| `src/parser/csharp/lexer_adapter.rs` | tree-sitter wrapper — only file importing `tree_sitter::*` |
| `src/parser/csharp/ast.rs` | All AST types (`Stmt`, `Expr`, `SourceFile`, etc.) |
| `src/analyzer/mod.rs` | Core analysis: `analyze_method`, `analyze_stmt`, `eval_expr`, `infer_receiver_type` |
| `src/analyzer/taint.rs` | `TaintState`, `TaintedValue`, `TaintHop`, `Finding` |
| `src/analyzer/call_graph.rs` | `MethodIndex` with primary + by-name fallback resolution |
| `src/sinks/mod.rs` | `SinkPattern`, `TaintedArgSpec`, `SinkRegistry::check()` |
| `tests/integration_test.rs` | 8 end-to-end tests; each runs the full pipeline on a fixture file |

## tree-sitter-c-sharp Grammar Note

**`variable_declarator` has no `equals_value_clause` wrapper** in tree-sitter-c-sharp 0.23.5. Children are directly `identifier "=" <expr>`. `lexer_adapter.rs` contains fallback logic to handle this. Any future changes to local variable parsing must account for this — `child_by_field_name("value")` will return `None`.
