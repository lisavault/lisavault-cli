# LisaVault CLI

Give programs, scripts and AI coding agents the secrets they need from your LisaVault vault,
without pasting them into files, chat windows or shell history.

Everything is decrypted on your computer. The LisaVault server only ever sees encrypted data.

## Install

Needs Node.js 20 or later and a free LisaVault account ([lisavault.com](https://www.lisavault.com)).

```bash
npm install -g @lisavault/cli
lisavault --help
```

## Sign in

```bash
eval "$(lisavault login --email you@example.com)"   # asks for your master password
```

The vault stays unlocked **in this shell only** and locks itself after 30 minutes without use
(`--idle <minutes>` to change it). In a new shell, or after it locks:

```bash
eval "$(lisavault unlock)"
lisavault lock      # lock now, everywhere
lisavault logout    # sign out of this computer
```

## Use a secret without showing it

Write references instead of values. A reference is `lv://<item name or id>/<field>`:

```bash
# .env
DATABASE_URL=lv://Production DB/password
STRIPE_KEY=lv://Stripe/field:secret-key
NODE_ENV=production
```

```bash
lisavault run --env-file .env -- npm start
```

The program gets the real values. If it prints one, you see `<concealed by LisaVault>` instead.
This is a safety net, not a guarantee: a program that changes a value before printing it is not
caught. `--no-masking` turns it off.

Fill a config file:

```bash
# config.tpl:  password: {{ lv://Production DB/password }}
lisavault inject -i config.tpl -o config.yml       # written readable by you only
```

Read one value, or a one-time code:

```bash
lisavault get "GitHub" --field username
lisavault totp "GitHub"
lisavault list --search github                      # names only, never values
```

Fields: `username` `password` `totp` `notes` `url` `card-number` `card-code` `card-expiry`
`cardholder` `field:<custom field name>`. If two items share a name, use the id from `lisavault list`.

## AI agents (MCP)

Give an AI coding agent (Claude Code, Claude Desktop, Cursor, …) the use of your secrets without
putting them in the conversation.

1. In LisaVault, make a folder (for example "AI agents") and put in it only what the agent needs.
2. Give the agent that folder:

   ```bash
   lisavault agent add "Claude Code" --folder "AI agents"
   ```

   It asks for your master password and prints the line to add the agent, for example
   `claude mcp add lisavault --env LISAVAULT_AGENT_KEY=… -- … mcp`. The key is shown once.

The agent can list the folder's items (names only), run a program with a secret in its environment
(`lv://Production DB/password`) and see that program's output with the secret concealed, and get
one-time codes. **Each use opens a window on your computer: Deny, Allow once or Allow 1 hour.**
With `--allow-write` it can save new logins (and have LisaVault make the password, which it never
sees). With `--allow-reveal` it can ask to see a value — asked every time.

```bash
lisavault agent list
lisavault agent log        # every request on this computer, with a tamper check
lisavault agent remove "Claude Code"
```

Access ends after 30 days (`--days`). Every use also appears in your LisaVault security activity log.

**What this does not do:** a program already running as you on this computer can read your files,
including the agent's configuration. LisaVault keeps secrets out of the AI conversation and limits
what the agent can ask for; it is not protection against malware on your account. A shared folder
gives the strongest limit: the agent holds only that folder's key.

## Scripts and CI

Without a terminal there is nobody to ask for the master password. Either export
`LISAVAULT_SESSION` from an earlier `unlock`, or pipe the password in:

```bash
printf '%s' "$MASTER_PASSWORD" | lisavault get "Deploy key" --password-stdin
```

Files live in `~/.config/lisavault` (or `$LISAVAULT_CONFIG_DIR`), readable by you only.

## Building from source

The tool is built against the LisaVault web app's encryption and vault code rather than a copy
of it. Clone the [web app](https://github.com/lisavault/lisavault-web) next to this repository,
into a folder named `bitsaver-webfrontend` (the project's original internal name, which the build
expects), then build here:

```bash
git clone https://github.com/lisavault/lisavault-web bitsaver-webfrontend
git clone https://github.com/lisavault/lisavault-cli
(cd bitsaver-webfrontend && npm ci)
cd lisavault-cli && npm ci && npm test && npm run build
```

The published npm package is complete and needs nothing else.

## Licence

MIT. The encryption code is LisaVault's own open-source library
([lisavault-crypto](https://github.com/lisavault/lisavault-crypto)); licences of the bundled
third-party code are in `dist/lisavault.mjs.LEGAL.txt`.
