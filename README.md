# recon.sh

Passive subdomain enumeration and live host discovery that tells you **what is new** since the last run.

> **Authorized testing only.** Run it only against assets you own or have written permission to test.

## Features

- Runs assetfinder, subfinder, amass and crt.sh in parallel, each with a time limit
- Keeps only in-domain names and supports an out-of-scope list
- Tracks history, so new subdomains and URLs stand out
- Rate-limited probing with ProjectDiscovery httpx

## Requirements

Linux with Bash 4.4+, `curl`, `jq`, `timeout` (coreutils) and [httpx](https://github.com/projectdiscovery/httpx) (not needed with `-n`).

Optional sources: [subfinder](https://github.com/projectdiscovery/subfinder), [assetfinder](https://github.com/tomnomnom/assetfinder), [amass](https://github.com/owasp-amass/amass). Missing ones are skipped. Amass command line output differs between major versions, so check `logs/amass.log` if it adds nothing.

## Usage

```bash
git clone https://github.com/Zaks14/recon-project.git
cd recon-project
./recon.sh example.com
./recon.sh -x out-of-scope.txt -r 20 example.com
./recon.sh -n example.com      # no requests to the target
```

Run `./recon.sh -h` for all options.

Out-of-scope file:

```text
# exact host
payment.example.com
# this host and everything below it
*.internal.example.com
```

Exclusions match host names, not IP addresses.

## Output (`results/<domain>/`)

| File | Content |
|---|---|
| `subs.txt` | In-scope subdomains from this run |
| `new_subs.txt` | Subdomains never seen before |
| `alive_urls.txt` | Live URLs |
| `new_urls.txt` | Live URLs never seen before |
| `alive_hosts.tsv` | URL, status, title, technologies |
| `alive.jsonl` | Full httpx output |
| `history/`, `logs/` | State between runs and error logs |

## Development

```bash
shellcheck recon.sh tests/run.sh
./tests/run.sh
```

## License

MIT

## Auto install

Missing tools are detected before the scan starts. The script asks before installing them; use `-y` to skip the question. Automatic installation needs apt-get.
