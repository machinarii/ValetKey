# Git through the broker

Fetch and push over HTTPS with no token on the client. Git talks to the broker instead of the git
host; the broker checks which machine is calling, adds the credential itself and forwards only to
the repositories the route allows. An agent on that machine can use the route but can never read
the token.

This is an `[api.*]` route like any other. Do not use a `[value.*]` route for a git token: it hands
the raw token to the client, where every process of that user can read it.

The examples use GitHub, an account called `acme` and a client called `devbox`. Tested with
fnox 1.35.3 and Python 3.13 on the broker.

## Publishing GitHub Actions workflow changes

Keep the broker's Git credential scoped to the intended repositories with Contents write access.
Leave Workflows write access with the owner. An agent that can use a broker route can exercise
the permissions behind it even when it cannot read the token. A writable deploy key on the agent
machine would also grant repository write access. Personal SSH keys authenticate as the owner
and have no separate workflow scope. [GitHub token permissions](https://docs.github.com/en/rest/repos/contents#create-or-update-file-contents) · [Deploy keys](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys)

For an occasional edit, use GitHub's web editor on a separate approver device. Review the proposed
workflow, commit to a topic branch, and open a pull request. Keep that browser session and any
Git credential or SSH agent used for the push beyond the reach of agent tooling, including
remote browser debugging and forwarded authentication sockets.

For a change prepared locally, use the approver device to fetch the proposed branch and review
its diff against the target branch. After adding or editing the workflow, stage the intended
files and run `git diff --cached -- .github/workflows/` to check the exact YAML going into the
commit. Review the complete change as well, including local actions, Makefile targets, and
scripts the jobs execute. Then commit and push the reviewed change to the topic branch.

Complete that review **before the first push or pull request that can trigger the workflow**.
A branch push or PR can start a job before merge approval. Keep ordinary test jobs on a
read-only `GITHUB_TOKEN` with no deployment secrets. An agent that can edit scripts called by
an existing job can influence what runs even without permission to edit the workflow file.
[GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use)

## 1. Store the credential in the form the git host expects

Git logs in to GitHub over HTTPS with a `Basic` header. fnox swaps a placeholder for the stored
value as it is, so the item must already hold the encoded form: base64 of `x-access-token:`
followed by the token.

| Stored value | What GitHub answers |
|---|---|
| base64 of `x-access-token:<token>` | `200` |
| the token as it is | `400` with an empty body (not valid base64) |
| the token as it is, with `auth = "Bearer {}"` | `401`: GitHub does not accept `Bearer` for git |

Create a fine-grained token limited to the repositories the client should reach, with **Contents:
read and write** and nothing else beyond the automatic Metadata. Then, with the token on the
clipboard, encode it and check the result before entering it:

```sh
# macOS (use xclip or wl-copy/wl-paste on Linux)
printf 'x-access-token:%s' "$(pbpaste)" | base64 | tr -d '\n' | pbcopy
pbpaste | base64 -d | grep -q '^x-access-token:github_pat_' && echo "encoded" || echo "NOT encoded"
```

File the request and enter the encoded value:

```sh
valetkey-broker request github-git-basic-acme --org local --purpose "git for acme's repositories from devbox"
# then: valetkey-entry <request id>   or the entry page
```

Use one token per account per job. Several machines can share it, because none of them holds it:
the route's `nodes` list says which machines may use it. [Several keys for one
service](several-keys-per-service.md) explains why, and which GitHub jobs get separate tokens.

## 2. Add the route

In `/etc/valetkey-broker/routes.toml` on the broker:

```toml
[api.git-acme]
org      = "local"
item     = "github-git-basic-acme"
upstream = "https://github.com"
auth     = "Basic {}"
methods  = ["GET", "POST"]
paths    = ["/acme/"]
nodes    = ["devbox"]
```

```sh
sudo valetkey-broker check local             # the [api.git-acme] line must say ok
sudo valetkey-broker routes install local    # refuses to change anything if the item is missing or ambiguous
```

`paths` limits the route to one account. The repository list on the token is the real limit; adding
a repository later means editing the token, not the route.

## 3. Point git at the broker

On each client in `nodes`:

```sh
git config --global url."https://valetkey-broker.<tailnet>.ts.net/local/git-acme/acme/".insteadOf "https://github.com/acme/"
git config --global http.https://valetkey-broker.<tailnet>.ts.net/.postBuffer 52428800
git ls-remote https://github.com/acme/<repository>.git    # read-only test
```

The first line reroutes every repository of the account without touching any remote. The second
makes git state the upload size up front: the broker reads a request body only when it carries a
`Content-Length`, and a body is capped at 50 MB, so one push larger than that is refused.

To go back to a direct login on a client, remove the rewrite with
`git config --global --unset-all url."<same address>".insteadOf`.

## Other git hosts

GitLab, Bitbucket, Gitea, Forgejo (Codeberg) and Azure DevOps work the same way: git logs in with
HTTP Basic, and the host's API is a second route. Rather than encoding the value yourself, file the
item with `--encode basic-pair` and enter `name:token` on the entry page; the broker stores the encoded
form. GitHub takes this too, as `x-access-token:<token>`.

```sh
valetkey-broker request gitlab-git-basic-acme --org local --encode basic-pair --purpose "git for acme's GitLab group from devbox"
valetkey-broker request-route git-gitlab-acme --org local --item gitlab-git-basic-acme --auth basic \
  --upstream https://gitlab.com --method GET --method POST --path /acme/
```

| Host | `upstream` | Enter | Token for git | `paths` | API |
|---|---|---|---|---|---|
| GitHub | `https://github.com` | `x-access-token:<token>` | fine-grained, Contents read and write | `/<account>/` | `https://api.github.com`, bearer |
| GitLab | `https://gitlab.com` | `oauth2:<token>` | `read_repository`, `write_repository` | `/<group>/` | same origin, path `/api/v4/`, bearer, with a token that has `api` |
| Bitbucket Cloud | `https://bitbucket.org` | `x-token-auth:<token>` | repository, project or workspace access token: Repositories read and write | `/<workspace>/` | `https://api.bitbucket.org`, path `/2.0/`, bearer |
| Gitea, Forgejo, Codeberg | `https://codeberg.org` | `<user name>:<token>` | repository read and write | `/<owner>/` | same origin, path `/api/v1/`, bearer |
| Azure DevOps | `https://dev.azure.com` | `:<token>`, nothing before the colon | Code read and write | `/<organization>/` | the same route: the API takes the same Basic login under `/<organization>/` |

Point git at the route as in step 3, with that host's address:
`url."https://valetkey-broker.<tailnet>.ts.net/local/git-gitlab-acme/acme/".insteadOf "https://gitlab.com/acme/"`.
For a self-hosted GitLab, Gitea or Forgejo, the `upstream` is your server's address. If it is on your own
network, write the route in `routes.toml` yourself. Each host's CLI (`glab`, `tea`, `az repos`) wants its
own login: the agent uses git and the API routes instead, or the CLI goes on the bellhop.

## Rotating the token

1. `valetkey-broker request github-git-basic-acme --org local --replace --purpose "…"` and enter the new
   value, encoded as above.
2. **Delete the backup item** (`github-git-basic-acme-backup-YYYYMMDD-HHMMSS`) in Vaultwarden. fnox finds an
   `[api.*]` item by name, the backup's name contains that name, and with two matches fnox does not
   start, which stops every route of the org.
3. `sudo valetkey-broker routes install local`, so fnox reads the new value. It checks step 2 for you and
   changes nothing if a backup is still there.

A restart or a reboot of the broker while such a backup exists still stops that org's read service. Until
fnox can look items up by id, do not leave backups of `[api.*]` items with a fixed key in the vault. Routes with a sign-in, a signature or the key in the address read their item by its exact name, so their backups are harmless.

## What the client can and cannot do

- It cannot read the token: the value exists only in Vaultwarden and in the fnox proxy's memory on
  the broker. The broker and the audit log see a placeholder.
- It can use the route for everything the token allows. The broker limits host, methods and the
  path prefix, but it cannot see inside a push, so it cannot tell one branch from another. If a
  branch deploys to production, protect it on the git host or keep pushes behind a human decision.
- Revoke a machine by removing it from `nodes` and running `valetkey-broker routes install`. Revoke the token
  on the git host.

## Troubleshooting

| Symptom on the client | Cause and fix |
|---|---|
| `502 backend unavailable` on every route of the org, and `valetkey-broker check` fails too | The read service is not running: fnox could not resolve one `[api.*]` item (missing, or its name is contained in another item's name). `sudo valetkey-broker check <org>` names it; fix the item, then `sudo valetkey-broker routes install <org>`. |
| `502 upstream error: SSLCertVerificationError` | A broker from before the Python 3.13 fix: fnox's proxy certificates have no Authority Key Identifier and the strict default check rejects them. Update the broker. |
| `400` with no message | The item holds the raw token, not the encoded form (section 1). |
| `401` | The token expired, was revoked or regenerated, or does not cover that repository. The entry page marks the item *may be expired*. |
| `403 not allowed` | The calling machine is not in the route's `nodes`. |
| `403 path not allowed`, `405` | The repository is outside the route's `paths`, or the method is not in `methods`. |
| A larger push fails, small ones work | `http.postBuffer` is not set for the broker's address on that client, or the push is over 50 MB. |
