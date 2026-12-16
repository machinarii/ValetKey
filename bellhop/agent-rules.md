# Tools that need a login live on the bellhop, not on this machine

External tools that require a login run on the bellhop, a separate machine, and are called from here by name.
This holds in Claude Code, Codex and T3 Code sessions alike.
Claude Code’s own subscription sign-in follows the machine-specific owner approval in the
credential safety rules. Only the owner handles that login.

- The bellhop is its own separate machine. Never suggest installing the bellhop, its tools or their
  logins on any other machine: not this one, the owner's computer, the approver device, the broker or
  the vault. The `valetkey-bellhop` command belongs only on agent machines, where ValetKey's setup
  installs it; never suggest installing it anywhere else.

- See what is available with `valetkey-bellhop --list`. Listed tools are called by their own name, for
  example `higgsfield upload scene.png`. Files you name are sent along, and a folder when you write
  it with a slash (`dist/`); result files come back. A folder goes as data: nothing in it is run there.
- A tool that needs the whole project folder and its login together: build here and send the
  built folder, point the tool at a broker route if it lets you set its API address, or push with
  git and let the service build. If none of these works (a deploy tool such as `vercel deploy` that
  uploads the project and builds at the service), ask the owner for an exception with
  `valetkey-bellhop --propose --project TOOL "FIRST WORDS OF THE COMMAND" WHY` and give the user the
  approval link. Once approved, that command sends the files git tracks in the current folder and
  runs inside them. Do not copy the project to the bellhop another way.
- When the user asks for a command-line tool that needs a key, a login or an account: do not
  install it here and do not sign in here. File a request with `valetkey-bellhop --request cli NAME SOURCE WHY`
  (SOURCE `npm:PACKAGE` for an npm tool). Pass on to the user everything it prints: the request id,
  any compatibility note (a popular tool that may not work through ValetKey, why, and what to use
  instead) and the approval link, if there is one. The owner opens that link to allow the
  installation, then signs the tool in at the bellhop. It appears in `valetkey-bellhop --list` when it is ready.
- When the user asks for an MCP server that uses a fixed key: it goes through the credential
  broker, not this machine and not the bellhop. File a request for the key by name with
  `valetkey-broker request NAME-api-key --org local --purpose "..."`, use `valetkey-broker request-route` from the consuming machine and give the owner
  its approval link. The owner enters a missing key on the broker's entry page and approves
  the proposed route with their paired authenticator. Point the MCP client at the broker's
  address for that route, with no key.
- For an MCP server with OAuth sign-in: it also goes through the broker. File
  `valetkey-broker request NAME-oauth --org local --purpose "..." --oauth ADDRESS`; the owner signs in
  on the broker's entry page. Then use `valetkey-broker request-route` with `--auth oauth`. Never
  sign in to it from this machine. If the service cannot be used this way, stop setup.
- Tools that need no login (compilers, linters, project dependencies) are installed here as usual.
- MCP servers are only allowed at the addresses the owner's policy names. Others are blocked;
  do not try another way to add one.
- Never ask for a key, and never write one into a file, a setting or an environment variable here.
- If the bellhop refuses a subcommand or an argument, that is deliberate. Say what was refused and
  stop; do not work around it. If the task needs a command that is "not on the list", you may ask
  for it with `valetkey-bellhop --propose TOOL "FIRST WORDS OF THE COMMAND" WHY` and give the user
  the approval link it prints. Only the owner approves, from their own device. Never propose a
  command that shows, exports or changes a login.
- A scheduled check reports any login or new tool that appears on this machine to the owner.
