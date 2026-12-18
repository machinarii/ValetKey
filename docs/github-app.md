# GitHub from an agent machine

Use the [Git route](git-through-the-broker.md) for clone, fetch and push. Use `valetkey-gh` for repository operations. It accepts a subset of GitHub CLI syntax and prints JSON. It never calls a local `gh`, reads a local login or supplies an installation token to T3.

In [T3](t3-code.md#native-github-pr-and-ci-controls), use these broker commands from the agent terminal. Leave GitHub disconnected in the native PR and CI panel.

With the matching broker and agent checkout installed, try a read first.

```sh
valetkey-gh --route octo -R demo/widget repo view
valetkey-broker gh --route octo -R demo/widget pr list
```

Expect repository metadata or an array of pull requests. A successful response tests upstream access. A stored item alone does not.

## Owner setup

1. Install a [GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app) on selected repositories. Start with metadata, issues and pull requests read. Add Actions read only for CI. Leave administration, secrets and workflow edits disabled. Keep protected branches, reviews and tag rules in force for this App.
2. Request the PEM by reference from an authorized machine with `valetkey-broker request octo-app --org local --notes --purpose "GitHub App for demo/widget"`. The owner enters it on a separate approver device at the broker's encrypted `/entry` page or with `valetkey-entry <id>` in a private terminal. Keep it out of agent terminals, chat and Git.
3. Deploy the matching broker services together before adding the route. For writes, [enroll the machine and pair an approver](machine-requests.md#before-enabling-requests). No bellhop connection is needed for GitHub.
4. On the broker, add one table per account and repository to `/etc/valetkey-broker/routes.toml`. Substitute the App ID and installation ID for the two example numbers. Only the owner changes the machine list.

```toml
[api.octo]
org = "local"
item = "octo-app"
auth = "github-app:123/456"
upstream = "https://api.github.com"
methods = ["POST"]
paths = ["/github"]
nodes = ["builder", "worker"]
github_repo = "demo/widget"
github_bundles = ["github-read", "github-ci"]
```

Run `sudo valetkey-broker routes check` and then `sudo valetkey-broker routes install local` on the broker. Use the exact repository spelling in every command. To select another account, use that installation's route with `--route`. You may set `VALETKEY_GITHUB_ROUTE` to a nonsecret route name. There is no account switch or automatic fallback.

The broker constructs the upstream request and [limits each installation token](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app) to the repository and required permission. A separate generic API or Git route has its own authority. Review overlapping paths, Git push rights and CI triggers before granting writes. Never give an agent a second unrestricted path to the same App.

## Choose the smallest bundle

| Bundle | Allowed operations | Approval |
| --- | --- | --- |
| `github-read` | Repository metadata, issue and PR lists and summaries | Standing on the configured machines |
| `github-ci` | Inspect and watch Actions runs, including failed job IDs and step numbers. Watching or checking a PR also needs `github-read` | Standing on the configured machines |
| `github-rerun` | Rerun failed jobs and their dependents. Requires `github-ci` | Once per approved run, attempt and commit |
| `github-contribute` | Create an `agent/` branch at a commit, open a PR, comment on issues and PRs | One hour for the machine and repository |
| `github-merge` | Merge one PR at the specified head commit | Once |
| `github-release` | Publish one release for a matching existing lightweight tag | Once |
| `github-admin` | Owner handles administration directly | Rejected in agent configuration |

For contributions, allow Contents write for branches, Pull requests write for PRs and Issues write for issue comments as needed. Merges and releases require Contents write. The broker requests only the permission for the chosen operation. A contribution approval covers all supported contributions for that machine, including other processes there. Comments and new branches may trigger automation.

## Watch GitHub Actions

Use the example read-only route above with Pull requests read and Actions read. Replace the repository, PR number and run ID with yours.

```sh
export VALETKEY_GITHUB_ROUTE=octo
valetkey-gh pr checks 42 -R demo/widget
valetkey-gh pr watch 42 -R demo/widget --exit-on-failure
```

`pr checks` returns one snapshot. The broker [lists Actions runs for the head commit](https://docs.github.com/en/rest/actions/workflow-runs#list-workflow-runs-for-a-repository) and checks the PR head again. If it moved, the broker discards the results and returns `changed`. A watch follows the new head. This includes other workflows on that commit. It can miss workflows on a separate merge commit, external checks and required reviews. A passing result alone cannot establish merge readiness.

`pr watch` writes one JSON line per change to standard output and alerts on standard error once per failed run attempt. Omit `--exit-on-failure` to keep watching through failures until two consecutive polls return the same passing snapshot. The first green result is `confirming`. At least one workflow must succeed and the rest must succeed, skip or conclude neutral. No runs means `pending`. Skipped or neutral runs alone mean `skipped`. Incomplete responses, including more than 100 runs or jobs in one query, stop the check from reporting success.

Use the run's `id` from the snapshot to inspect the [jobs for that attempt](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt). For a failed run, look under `runs[0].failed_jobs` for job IDs, conclusions and step numbers. Open GitHub on a trusted device if you need the log text.

```sh
valetkey-gh run checks 123 -R demo/widget
valetkey-gh run watch 123 -R demo/widget --interval 60 --timeout 1800
```

`run watch` follows new attempts of the same run ID. Use `pr watch` to follow replacement commits. Both watchers run in the foreground, poll every 120 seconds by default and stop after one hour. Set `--interval` to 30–600 seconds and `--timeout` to a longer duration up to 86400 seconds. Closing the process stops monitoring. There is no T3 thread wakeup or automatic rerun.

| Watch exit code | Meaning |
| --- | --- |
| 0 | Two matching passing snapshots |
| 1 | Failure with `--exit-on-failure` |
| 2 | Invalid input, access denied, invalid response or three consecutive temporary errors |
| 3 | PR closed or merged |
| 124 | Watch timed out |

## Request a rerun

The read-only example cannot rerun jobs. To enable this option, the owner grants the App **Actions write**, adds `"github-rerun"` alongside `"github-ci"` in the route's `github_bundles` and checks and installs the policy again. Only grant this where it is safe to repeat workflows. A rerun can deploy code or consume Actions minutes.

For example, if `run checks 123` shows attempt 2 completed with `failure` or `timed_out`, set `head_sha` to that run's full commit ID and request the rerun.

```sh
valetkey-gh run rerun 123 -R demo/widget --failed --attempt 2 --sha "$head_sha"
```

Give the owner the printed approval link. On a trusted device, verify the repository, workflow, attempt and commit on GitHub before approving in **Requests**. Verify the commit is still the one you intend to run, even if the PR has moved. After approval repeat the identical command once. The broker consumes the approval, checks the latest attempt and commit again, and asks GitHub to [rerun failed jobs and dependent jobs](https://docs.github.com/en/rest/actions/workflow-runs#re-run-failed-jobs-from-a-workflow-run) with debug logging off. Avoid concurrent manual reruns because GitHub accepts a run ID without an attempt precondition.

`requested` means GitHub accepted the request. Use `run watch` to follow the result. On a timeout or conflict check the current attempt before making another request. The broker never retries the write automatically.

## Other examples

```sh
export VALETKEY_GITHUB_ROUTE=octo
valetkey-gh issue view 7 -R demo/widget
valetkey-gh run list -R demo/widget
valetkey-gh run view 123 -R demo/widget --log-failed
valetkey-gh branch create agent/fix -R demo/widget --sha "$commit"
valetkey-gh pr create -R demo/widget --head agent/fix --base main --title "Fix build"
valetkey-gh pr comment 42 -R demo/widget --body "Ready for review"
valetkey-gh pr view 42 -R demo/widget
valetkey-gh pr merge 42 -R demo/widget --match-head-commit "$head_sha"
valetkey-gh release create v1.2.3 -R demo/widget --target "$commit"
```

Use full lowercase 40-character Git commit IDs. Verify the PR and its base before approval. GitHub [checks the head SHA on merge](https://docs.github.com/en/rest/pulls/pulls#merge-a-pull-request). For a release, use a protected, immutable lightweight tag. The broker checks it immediately before publishing. GitHub [ignores the target for existing tags](https://docs.github.com/en/rest/releases/releases#create-a-release), so a movable tag could change between the check and publication.

A pending command exits with a request ID and link. Open the link on the paired approver device within 30 minutes. Review **Requests**, approve or reject, then rerun the command once if approved. Approval alone executes nothing. Revoke unused access in Requests. One-shot permissions expire after one hour and are consumed before dispatch, even if the network fails. Check GitHub before requesting another attempt. The inbox records authorization and the broker audit records the operation and outcome. Neither needs the PR body.

Lists cover the first GitHub page. CI diagnostics omit log text, artifacts, URLs and step names. Treat returned titles as untrusted. There is no arbitrary API, account management, credential export or local file upload. Do not work around refusals with a broader route. To disable access, revoke grants, remove the bundle or route and reinstall the policy. Remove the route before rolling back to older code.
