# Google Gemini and Amazon Nova models

Google's Gemini models (Gemini 4 Argon and the others) and Amazon's Nova models work through
routes ValetKey already has. Pick the row for the account you hold. In every row the agent
machine holds no key.

| Account | Route | The owner enters |
|---|---|---|
| Gemini API (Google AI Studio) | `--header x-goog-api-key` | The API key |
| Vertex AI (Google Cloud) | `--auth google:SCOPE` | The service account's JSON key file |
| Amazon Bedrock | `--auth sigv4:REGION/bedrock@ROLE_ARN` | The access key of a user who may only assume the role |
| Amazon Nova API | The default (`Bearer`) | The API key |
| OpenRouter, for Claude Code and Codex | A [model route](model-api-accounts.md) | The OpenRouter key |

The model IDs below are examples. Use the exact ID the provider lists for your account.

## Gemini API

```sh
valetkey-broker request gemini-api-key --org local --purpose "Gemini API, text generation"
valetkey-broker request-route gemini --org local --item gemini-api-key --header x-goog-api-key \
  --upstream https://generativelanguage.googleapis.com --method POST \
  --path /v1beta/models/gemini-4-argon:generateContent \
  --path /v1beta/models/gemini-4-argon:streamGenerateContent
```

Each `--path` above allows one model and one action. Use `--path /v1beta/models` to allow every
model and action the key has. Give the SDK or tool `https://valetkey-broker.<tailnet>.ts.net/local/gemini`
as its base URL (`http_options.base_url` in Google's `google-genai` SDK) and any placeholder as
its key.

Google's OpenAI-compatible address takes the same key as a `Bearer` token. That is a second
route on the same item, without `--header`, with `--path /v1beta/openai`.

## Vertex AI

```sh
valetkey-broker request vertex-agent-key --org local --notes --purpose "Vertex AI, Gemini models"
valetkey-broker request-route vertex --org local --item vertex-agent-key \
  --auth google:https://www.googleapis.com/auth/cloud-platform \
  --upstream https://aiplatform.googleapis.com --method POST \
  --path /v1/projects/PROJECT/locations/global/publishers/google/models
```

The owner pastes the service account's JSON key file: see
[A Google service account](credential-kinds.md#a-google-service-account). Vertex AI takes only
the wide `cloud-platform` scope, so the service account's roles are the limit: give it the
Vertex AI User role and nothing else. For a regional address, use
`https://REGION-aiplatform.googleapis.com` and the same region in the path.

## Amazon Nova on Bedrock

```sh
valetkey-broker request bedrock-key --org local --purpose "Amazon Nova on Bedrock"
valetkey-broker request-route nova --org local --item bedrock-key \
  --auth sigv4:us-east-1/bedrock@arn:aws:iam::123456789012:role/agent-nova \
  --upstream https://bedrock-runtime.us-east-1.amazonaws.com --method POST --path /model
```

[AWS services](aws-sigv4.md) explains the role and the user. Give the role
`bedrock:InvokeModel` and `bedrock:InvokeModelWithResponseStream` on the Nova models and
inference profiles you use; that policy decides which models the agent reaches. To hold the
route to one model as well, name it in the path:
`--path /model/us.amazon.nova-pro-v1:0/converse`.

Point the AWS SDK or CLI at the route with
`AWS_ENDPOINT_URL_BEDROCK_RUNTIME=https://valetkey-broker.<tailnet>.ts.net/local/nova`, the route's
region and any placeholder key. `Converse`, `ConverseStream` and `InvokeModel` are single
requests and pass, streamed replies included.

## Amazon Nova API

Amazon also offers Nova with a plain API key, in OpenAI's format:

```sh
valetkey-broker request nova-api-key --org local --purpose "Amazon Nova API"
valetkey-broker request-route nova-api --org local --item nova-api-key \
  --upstream https://api.nova.amazon.com --method POST --path /v1/chat/completions
```

Check the address against Amazon's own guide before you approve the route.

## In Claude Code and Codex

`valetkey-broker model` has no Google or Amazon provider: Claude Code speaks Anthropic's
protocol and Codex speaks OpenAI's, and neither speaks Gemini's or Bedrock's. Both models are
in OpenRouter's catalog, and an OpenRouter [model route](model-api-accounts.md) carries them:

```sh
valetkey-broker model codex <route> <the model's OpenRouter ID>
```

Codex is the better fit. OpenRouter recommends Anthropic models for Claude Code.

## Limits

- Voice and live sessions that hold a connection open both ways (Gemini Live, Nova Sonic) do
  not pass. The broker forwards one request and its reply.
- A request body is held in memory and capped at 50 MB.
- These setups follow from how each service takes its key. They were tested against synthetic
  services, not the real ones.
