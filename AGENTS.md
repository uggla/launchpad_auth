# Repository Guidelines

## Project Structure & Module Organization
The service is centered in `src/main.rs`, which wires the Axum router, handlers, and shared `AppState`. Package metadata and dependencies live in `Cargo.toml`, while `Cargo.lock` pins exact versions. Runtime build artifacts emit to `target/` and should stay untracked. Configuration relies on the `BASE_URL` environment variable; set it before launching if the default `http://localhost:3000` is not accurate.

## Build, Test, and Development Commands
- `cargo run` — builds and runs the service; set `BASE_URL` inline when testing redirects, e.g. `BASE_URL=http://localhost:5173 cargo run`.
- `cargo fmt` — formats the whole crate with `rustfmt`.
- `cargo clippy --all-targets --all-features` — lints with Clippy’s default pedantic hints.
- `cargo check` — fast static build validation useful for pre-commit hooks.
- `cargo test` — placeholder until explicit tests exist; add integration tests for auth callbacks before enabling in CI.

## Coding Style & Naming Conventions
Follow idiomatic Rust: four-space indentation, snake_case for functions and modules, PascalCase for types, SCREAMING_SNAKE_CASE for constants, and short async handler names. Keep handler logic small and extract helpers into modules if the project grows; place shared utilities in new files under `src/` and expose them with `mod` declarations. Run `cargo fmt -- --check` in CI to enforce formatting, and keep imports ordered by `rustfmt`.

## Testing Guidelines
Use `cargo test` as the primary test runner; add asynchronous unit tests with `#[tokio::test]` when verifying request handlers. Create integration tests inside a `tests/` directory mirroring the public API (e.g. `tests/login_flow.rs`) and spin up the router with `axum::Router::into_make_service`. Target meaningful coverage of auth flows—cookie issuance, CSRF validation, and OpenID verification failures—and document any gaps in the PR description.

## Commit & Pull Request Guidelines
Prefer Conventional Commit prefixes (`feat:`, `fix:`, `chore:`) followed by an imperative summary, keeping the first line under 72 characters. Group related changes per commit and include context or follow-up steps in the body when necessary. PRs should describe the user-facing impact, list key technical changes, link related issues or Launchpad tasks, and note manual testing steps (e.g. curl command or browser workflow). Attach screenshots of HTTP responses or logs when they clarify behavior changes.

## Security & Configuration Tips
Never hard-code secrets or Launchpad credentials; rely on environment variables or a `.env` file excluded from version control. When developing with public tunnels, update `BASE_URL` to the externally reachable address so the OpenID provider can complete callbacks. Log sensitive data at debug level only and scrub identifiers before sharing traces outside the team.

## HTTP Routes & Behaviors
- `GET /` — shows session status; renders Launchpad display name, slug, OpenID URL, email, and avatar when cookies are present; otherwise prompts to visit `/login`.
- `GET /login` — initiates Launchpad OpenID sign-in. Enforces canonical host defined by `BASE_URL`, issues CSRF nonce cookie, and redirects to `https://login.launchpad.net/+openid`.
- `GET /openid/callback` — Launchpad return endpoint. Verifies CSRF cookie, calls `check_authentication`, hydrates profile data (display name, slug, logo URL) via Launchpad REST API, persists cookies, and prints a confirmation page. On failures, redirects to `/`.
- `GET /logout` — purges all `lp_user*` cookies and CSRF nonce, confirming logout with a simple HTML page and links back to `/` or `/login`.
