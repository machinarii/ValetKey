# Native Claude OAuth and Remote Control

Use `claude-remote` only when the owner wants a separate native Claude.ai session on that machine. [Claude Code Remote Control](https://code.claude.com/docs/en/remote-control) needs a full Claude.ai login. A setup token cannot start it.

## Owner setup

1. Deploy the matching broker release, including the front, entry and approval services. The machine must appear in `[security].agent_nodes`. The owner needs a paired approver device. No new credential route is required.
2. From a reviewed checkout, run `./install.sh client --agent` on the agent machine as its usual user. Keep the configured HTTPS broker origin. The installer preserves an unrelated command named `claude-remote`.
3. Select the absolute path of the official native Linux or macOS Claude executable. Check its provenance before use. Keep any existing setup-token launcher separate. The new launcher rejects script wrappers. The executable format check alone cannot authenticate a binary.

   ```sh
   export CLAUDE_NATIVE_BIN=/absolute/path/to/native/claude
   claude-remote --status
   ```

4. If the owner chooses to sign in, use a private terminal under the account that will run Remote Control. Launch the selected native executable with `auth login` in a clean shell and select Claude.ai. Complete the browser flow personally. Do not send sign-in links or codes to an agent. Run `claude-remote --status` again.
5. On the paired device open **Broker entry → Sessions** at `/entry/sessions`. If prompted, enter your ValetKey password and then your authenticator code. Verify the machine and recent native login report. During the owner session, select **Allow launches for up to 1 hour**. The launch grant can outlast the owner session. The grant ends earlier if the reported login expires first.
6. From the intended project directory run `claude-remote`. Claude Code handles project trust and the connection. Keep the pairing link private. A grant confirms launch permission only. Claude still checks subscription eligibility, settings and connectivity.

Use `--binary /absolute/path/to/native/claude` instead of setting the path variable if preferred. No account passwords, OAuth tokens or session files belong in the broker configuration.

## When Remote Control still reports an inference-only token

Check `type -a claude`. A launcher earlier on your PATH can set
`CLAUDE_CODE_OAUTH_TOKEN` again after `env -u` clears it. Keep the T3 launcher in place.
For example, on Apple silicon with a verified Homebrew binary, run this as the user
who will start Remote Control.

    claude-remote --binary /opt/homebrew/bin/claude --status

If the native login is unavailable or expired, sign in privately and check again.

    env -u CLAUDE_CODE_OAUTH_TOKEN -u CLAUDE_CONFIG_DIR -u ANTHROPIC_API_KEY \
        -u ANTHROPIC_AUTH_TOKEN -u ANTHROPIC_BASE_URL /opt/homebrew/bin/claude auth login
    claude-remote --binary /opt/homebrew/bin/claude --status

If the login is available but launch is blocked, follow step 5. Once allowed,
run this in the project directory. The launcher supplies the Remote Control subcommand.

    claude-remote --binary /opt/homebrew/bin/claude

## Notifications and recovery

`claude-remote --watch` runs in the foreground and checks every five minutes. It prints a notice when status changes, including an expected expiry within 24 hours, an expired login, sign-out or a broker outage. Stop with Ctrl+C. No background job or external messaging service is installed. Refresh the web page to see new reports. A report older than 15 minutes cannot be used to grant access.

Claude Code owns refresh and reauthentication. The [CLI reference](https://code.claude.com/docs/en/cli-reference) documents the `auth status` JSON fields. Versions before 2.1.318 may omit `loginExpiresAt`. An unknown expiry has no countdown. A missing or incompatible status report cannot start a session. If another auth method takes precedence, review the native Claude configuration privately. The launcher never changes settings or falls back to a setup token.

## Security boundary

ValetKey receives only a recognized authentication method and expected expiration. The broker records the time, reporting machine, stable device identity and launch grant. The page shows the configured setup-token route separately. A route does not prove a working login. Status reports describe the last reporting user on a machine and are advisory. They are not account attestations.

The launcher checks approval on every start. A reported device change, failed status probe, sign-out or different authentication method clears access. Revoking blocks future launches through this launcher. Stop active sessions in Claude Code. Anyone able to run native Claude directly can bypass the launcher. Use managed endpoint controls for machine-wide enforcement.

Native login creates a local Claude session with broader privileges than a setup token. Other processes running as that user may be able to use it. Keep the machine broker-only for tool, MCP and project credentials. No raw-value grant, Claude or Codex settings change, or T3 launcher replacement is part of this feature.
