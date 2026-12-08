# Contributing to SSH Commander

Thank you for your interest in contributing to **SSH Commander**!

## Development Setup

1. Fork and clone the repository:

   ```bash
   git clone https://github.com/ifekri/sshCommander.git
   cd sshCommander
   npm install
   ```

2. Make your changes:
   - Server logic lives under `server/` (ES modules, Node.js >= 20).
   - UI source lives under `ui/src/app.js`, `ui/src/styles.css`, and `ui/template.html`.
   - Security rules and operational runbooks live in `rules/AGENTS.md` and `skills/ssh-server-ops/SKILL.md`.

3. Rebuild the self-contained MCP App UI bundle whenever you modify `ui/src/*` or `ui/template.html`:

   ```bash
   npm run build:ui
   ```

4. Run the automated test suite:
   ```bash
   npm test
   ```

## Contribution Guidelines

- **Keep secrets isolated:** Never expose private keys, passphrases, or passwords in tool outputs, logs, or error messages.
- **Keep `ui/app.html` self-contained:** Do not introduce external CDN scripts or stylesheets; the default MCP App CSP blocks external network resources.
- **Preserve cross-platform compatibility:** Use `node:path` and avoid OS-specific shell assumptions in the local Node.js server (remember that the client may run on Windows, macOS, or Linux while targets are typically Linux/Unix).
- **Add tests for new behavior:** Extend `test/ssh-commander.test.mjs` whenever adding new tools, guardrails, or key formats.
- **Use English** for all code, comments, commit messages, and documentation.
