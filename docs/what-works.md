# What works with ValetKey

Services and tools ask for their key in different ways. This is what ValetKey handles, and what
it leaves out on purpose. In every row that works, the agent machine holds no key.
[Credential kinds](credential-kinds.md) has the commands for each.

**Remote MCP servers and HTTP APIs** (through the broker)

| The service asks for | Works | How |
|---|---|---|
| A fixed key in the `Authorization` header (Bearer, or any other form) | Yes | A route; `--auth bearer` is the default |
| A user name and a password (HTTP Basic) | Yes | `--encode basic` for a key alone, `--encode basic-pair` for `name:password` |
| A key in a header of its own (`X-API-Key`, `xi-api-key`) | Yes | `--header NAME` |
| Two keys in two headers | Yes | `--also HEADER=ITEM` |
| A key in the address (`?key=…`, or part of the path) | Yes | `--query NAME`; a key in the path is the owner's to write (`prefix`) |
| A sign-in in your browser (OAuth), the service registers clients itself: most remote MCP servers | Yes | `--oauth ADDRESS`, then you sign in on the entry page |
| A sign-in with an app you registered at the service, or a client metadata document | Yes | The same, and you enter the app's client ID on the entry page |
| A client ID and a client secret, no person signs in (OAuth client credentials) | Yes | `--auth client-credentials:TOKEN_URL` |
| A Google service account key file | Yes | `--auth google:SCOPE` |
| A GitHub App's private key | Yes | `--auth github-app:APP/INSTALLATION` |
| AWS, including the AWS MCP Server (requests signed as an IAM role) | Yes | `--auth sigv4:REGION/SERVICE@ROLE_ARN`: [AWS services](aws-sigv4.md) |
| S3-compatible storage outside AWS (R2, B2, MinIO) | Yes | `--auth sigv4-key:REGION/SERVICE` |
| A service on your own network: another port, its own certificate | Yes | The owner writes the route (`ca`, port) |
| Git over HTTPS | Yes | [Git through the broker](git-through-the-broker.md) |
| Google Gemini models (API key or Vertex AI) and Amazon Nova models (Bedrock or API key) | Yes | [Gemini and Nova models](gemini-and-nova.md) |
| Model APIs for Claude Code and Codex (Anthropic, OpenAI, OpenRouter) | Yes | [Model API accounts](model-api-accounts.md) |
| A WebSocket or another connection that stays open both ways (realtime voice, market streams) | No | The broker forwards one request and its reply, streamed replies included |
| A signature of its own on each request (exchange HMAC schemes, OAuth 1.0a, keys that must be elliptic-curve) | No | Only AWS's signature is built in |
| A secret inside the request body, or a client certificate (mTLS) | No | Run the caller on a trusted server |
| A sign-in the service describes at no `/.well-known/` address | No | If it comes as a command-line tool, use the bellhop |

**Command-line tools**

| The tool | Works | How |
|---|---|---|
| Keeps its own login or key file, and needs only the files or folders you name | Yes | The [bellhop](../bellhop/README.md) runs it; `dist/` goes along as data |
| Lets you set the address of its API (git, AWS CLI, most SDKs) | Yes | It runs on the agent machine, pointed at a broker route |
| Must run in the whole project folder with its login beside it (deploy tools that build, infrastructure tools, image pushes) | Only as an exception you approve | [Three ways around it](project-folder-tools.md): point it at the broker, send only the built folder, or push with git and let the service build. A deploy tool that builds at the service can be [approved with the project folder](project-folder-tools.md#4-an-exception-you-approve) |
| [SSH to a LAN machine](lan-ssh.md) | Owner-approved commands | Agents request one named command with `valetkey-broker access ssh ALIAS COMMAND`. The trusted server uses a private key or password |
| Speaks no HTTP: a database or mail password | Not from an agent machine | A [trusted server](secure-setup.md) holds the key and offers a narrow service |

**MCP servers that run as a local program**

| The server | Works | How |
|---|---|---|
| Needs no key | Yes | Installed on the agent machine as usual, after the security check in the rules |
| Needs a key in its environment | No, not on an agent machine | Use the service's remote MCP server through a broker route, or run the server on the bellhop |
| Needs a key and the project folder together | No | The agent already reads the folder with its own tools; give it the service through a broker route |

The same table is in the rules that Claude Code, Codex and T3 Code sessions read, so an agent
picks the row before it asks you for anything.
