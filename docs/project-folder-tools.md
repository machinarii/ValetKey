# Tools that need the project folder

Some tools want two things at once: a login, and the whole project folder. Deploy tools are the
usual case: they read the project's configuration, build it, and upload the result with your
account.

ValetKey keeps those two apart. The project folder is on the agent machine, where the agent
writes code and no key is held. The login is on the broker or the bellhop, where no agent runs.
A tool that must have both in one place does not fit, and ValetKey does not make it fit:

> If the whole folder went to the bellhop, the tool would run there with its login in reach,
> and it would obey what the folder says: build commands, hooks, plug-ins, a registry address.
> The agent writes that folder. An agent that was tricked could then run its own code next to
> the login and copy it. That is the one thing the bellhop exists to prevent.

Three ways work instead. Each keeps the folder and the login on different machines. When none
fits, you can approve an exception for one command (way 4).

## 1. Point the tool at the broker

If the tool, or the SDK it is built on, lets you set the address of its API, give it a broker
route. The tool runs on the agent machine, in the project folder, with a placeholder where the
key would go. The broker adds the real key on the way out.

| Tool | Setting | Route |
|---|---|---|
| `git` over HTTPS | the remote's address | [Git through the broker](git-through-the-broker.md) |
| AWS CLI and SDKs | `--endpoint-url` or `AWS_ENDPOINT_URL`, any placeholder key | [AWS services](aws-sigv4.md) |
| S3 tools for R2, B2, MinIO | the endpoint address, path-style | [S3-compatible storage](credential-kinds.md#s3-compatible-storage-outside-aws) |
| `npm publish` | `--registry`, with any placeholder token | a route with `--auth bearer` |
| Most HTTP SDKs | `base_url` or a similar option | the kind the service asks for: see [Credential kinds](credential-kinds.md) |

Check the tool's own guide for the setting's name. Give the route only the methods and paths
the tool needs. A request body is held in memory and capped at 50 MB. Git and the AWS forms are
tested in this repository; the other rows follow from how those tools send their key.

## 2. Build here, send only the result to the bellhop

Build on the agent machine, where no login is needed. Then let the bellhop's copy of the tool
upload the result. A file you name goes along, and so does a folder when you write it with a
slash:

```sh
npm run build                          # here: the project's own code runs on the agent machine
sometool deploy dist/                  # on the bellhop: dist/ goes along as plain files
sometool deploy --dir=./dist
```

The folder arrives as data: plain files and folders, no links, nothing run. This is safe only
for a command that treats the folder as data. On the bellhop, allow the upload command and
nothing that builds, installs or runs what is inside the folder. The owner decides that in
the tool's `allow` list; see the [bellhop's rules](../bellhop/README.md#rules-the-bellhop-enforces).

Limits: the folder must fit in one upload (`max_upload_mb`, 50 MB by default), with at most
10,000 files. The tool runs in an empty folder, so a configuration file it expects beside the
command is not there; pass what it needs as options.

## 3. Push, and let the service build

Most hosting services build from a Git repository, and a CI service can run any tool with
secrets it keeps itself. The agent then needs one thing: `git push`, which goes
[through the broker](git-through-the-broker.md).

- Hosting with a Git integration: connect the repository at the service once; every push deploys.
- Anything else (publishing a package, pushing an image, applying infrastructure changes):
  a CI workflow in the repository, with its secrets stored at the CI service.

For changes that must not happen without you, protect the branch or require an approval at
the CI service: the agent can push, and you release.

## 4. An exception you approve

Some deploy tools upload the whole project and build at the service, and offer no other way:
`vercel deploy` is the usual case. For such a command the agent can ask for the project folder to
go along, and you decide on the broker's approval page, with your authenticator:

```sh
valetkey-bellhop --propose --project vercel "deploy" "deploy the site to preview"
```

The page names the tool, the command, the machine that asked and the reason, says that the
project folder goes along, and shows the risk. Once approved, for as long as you chose:

- `vercel deploy` on that agent machine sends the files git tracks in the current folder, new
  files git does not ignore, and the tool's link to its project (`.vercel/project.json`,
  `.netlify/state.json`). `.env`, `node_modules` and everything else git ignores stay behind.
  Outside a git repository nothing is sent and the command stops.
- The command runs inside that copy on the bellhop, which is deleted afterwards. The bellhop's
  other rules still hold: blocked options, paths outside the folder, and anything that touches
  the login.
- Only that command gets the folder. The same command on the tool's `allow` list, or approved
  without the folder, runs in an empty folder as before.

This accepts the risk described at the top, for one command: if the tool runs or obeys something
the agent put in the folder, that runs next to the login. Approve only a command that uploads and
builds elsewhere, never one that builds, installs or runs scripts on the bellhop (`vercel build`,
`netlify deploy --build`, `terraform apply`). Sign the bellhop's copy of the tool in with a login
limited to that project, so a copied login reaches no more than the agent could already deploy.

## What stays unsupported

- A tool that must run inside the project folder **with its login on the same machine** and
  that runs the project's code there: deploy tools that build before they upload, infrastructure
  tools that load providers and state from the folder, image builds that push to a private
  registry. Way 4 can technically carry them; do not approve them.
- An MCP server started as a local program with a key in its environment. Use the service's
  remote MCP server through a broker route. The agent already reads the project folder with
  its own tools.

Use way 1, 2 or 3 for these, or run the tool yourself.
