# Boma

*A boma is the fenced homestead that keeps the herd safe at night.*

Boma checks your websites, domains and git repositories, and tells you only when something needs you. I built it because I look after several clients at once, and nothing warned me when a domain was about to lapse or when work had never been backed up.

[![A Boma report listing three urgent findings](docs/report.png)](https://kgosi-kamanda.github.io/boma-monitor/)

**[Open the live sample report](https://kgosi-kamanda.github.io/boma-monitor/)** and choose red, amber or info to filter it. The companies in it don't exist. It rebuilds itself on the first of each month. To build it yourself, run `npm run demo`.

## What it checks

| Area | Examples |
| --- | --- |
| Websites | Down, slow, showing an error page, or served from the wrong host |
| Certificates and domains | Close to expiry, invalid, or expired |
| DNS and email | Changed records, and missing or weak SPF, DMARC and DKIM |
| Exposed files | `.env`, `.git`, database dumps and backups that anyone can download |
| WordPress | Outdated core and plugins, public login names, known vulnerabilities |
| Git repositories | Work never pushed, no remote, committed secrets, forgotten changes |
| Deploys | Which commit a live site is running, and what never went out |

Each finding is red (act today), amber (this week) or info, and comes with a suggested fix. Boma never edits your projects or your sites. It writes only to its own folder, `~/.boma`, and never copies secret values into a report.

## Quick start

You need Node 20 or later and git. The main tool has no other packages to install. Scans run on macOS and Linux. Notifications, `--open` and the built-in schedule need macOS.

```bash
cp boma.config.example.json boma.config.json
```

Edit `boma.config.json` with your own sites and GitHub name. Git ignores that file, so your site list stays private. Then run:

```bash
node bin/boma.mjs scan --open
```

**Only add sites you own or have permission to test.** A full scan requests well-known sensitive paths, such as `/.env`, to check that they are closed.

## Everyday commands

| Command | What it does |
| --- | --- |
| `node bin/boma.mjs scan` | Full scan and report |
| `node bin/boma.mjs scan --sites-only` | Quick check of sites and DNS |
| `node bin/boma.mjs open` | Open the latest report |
| `node bin/boma.mjs snooze <key> 30` | Hide a finding for 30 days |
| `node bin/boma.mjs schedule install` | Full scan each morning, and site checks every 15 minutes |
| `node bin/boma.mjs report` | Monthly report for each client |
| `node bin/boma.mjs doctor` | Check that everything is set up |

`scan` exits with code 2 when anything is red, so other scripts can act on it.

## Alerts

- **Mac notifications** work without setup.
- **ClickUp** can open a task for each red finding. Add the two values from `.env.example` to `.env` and turn it on in the config.
- **Phone alerts** come from a small Cloudflare Worker that checks your sites every 5 minutes, even while your computer sleeps. Run `worker/deploy.sh` to set it up.

## Design decisions

- **A site gets a second chance.** Boma retries once before calling a site down.
- **It reads content, not just status codes.** Many hosts answer 200 for any address, so `/.env` counts only if the reply looks like a real settings file.
- **DNS changes need two sightings.** One odd reply never raises an alert.
- **Sleep isn't downtime.** Uptime figures leave out the hours your computer was off.
- **Findings have memory.** Boma tracks when each one opened, got worse or was fixed, so it alerts you once.

## Tests

```bash
npm test
```

The tests build a deliberately messy set of git repositories and check that Boma finds each problem. They also check that no secret value reaches the report.

## Licence

[MIT](LICENSE). Use it, change it and share it, as long as you keep the copyright notice.
