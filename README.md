# latexdo-bot

Comments on new [latexdo-desktop](https://github.com/latexdo/latexdo-desktop) issues:
likely cause, files involved, what is missing, and labels. It never changes code.
Nothing here ships with LatexDo.

1. GitHub calls the Cloudflare Worker (`worker/`) when an issue is opened.
2. The Worker checks the signature and that the author has write access, then starts
   the `triage` workflow in this repository.
3. The workflow runs an open model on the Actions runner, reads the code, and posts one
   comment as `latexdo-bot` (`scripts/triage-issue.mjs`).

For any other issue: **Actions → triage → Run workflow**.

## Setup

In the `latexdo-bot` GitHub App:

- Give its installation access to `latexdo-desktop` and `latexdo-bot`.
- Generate a private key.
- Turn on the webhook: the Worker's URL, and a random secret.
- Subscribe to the **Issues** event.

Then store the secrets. Never put them in a file here:

```sh
gh secret set LATEXDO_BOT_PRIVATE_KEY -R latexdo/latexdo-bot < key.pem
npx wrangler secret put LATEXDO_BOT_PRIVATE_KEY < key.pem
npx wrangler secret put WEBHOOK_SECRET
npm run deploy
```

## Develop

```sh
npm install
npm test
```
