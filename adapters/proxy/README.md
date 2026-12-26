# Proxy adapter (optional): read-only web

**Optional.** You only need this when the harness has no network allow list of its own, or when you want upload blocking for interactive agents that have the open web (`allowed_domains: ["*"]`). The harness sandbox's domain allow list (C-C1) and a filtering resolver (C-C2) come first.

`readonly-web.py` is a [mitmproxy](https://mitmproxy.org) addon. It reads the same `security/agent-policy.yaml` through `tools/_policy.py`:

- hosts in the agent's `network.allowed_domains` get full access (any method, bodies allowed);
- hosts matching `patterns/exfil-domains.txt` are blocked entirely;
- every other host is **read-only**: `GET` and `HEAD` only, URL length at most 2048 characters, no request body, no `multipart/form-data`;
- every request is logged as one JSON line to `<audit dir>/proxy-<agent>.jsonl` (or `PROXY_LOG`), and the first request to a host each UTC day prints `NEW DOMAIN <host>`, which is what you review weekly.

`"*"` in `allowed_domains` lists no host here, so an open-web agent gets a read-only web, not a fully open one.

## Requirements and trade-offs

- **mitmproxy** must be installed for the proxy process only. It is not a dependency of the rest of the baseline; the tests import the addon without it. Pin and hash it like any other dependency.
- **The agents' environment must trust the mitmproxy CA**, otherwise HTTPS requests fail or are not inspected. Install the CA only in the agent users' trust stores, never machine-wide for humans, and protect the CA key (it can impersonate any site to those users).
- Requests that do not go through the proxy are not covered. Force it with the sandbox network settings, `HTTPS_PROXY`/`HTTP_PROXY` in the agent environment, and an OS firewall rule that allows only the proxy to reach the internet for the agent users.
- GET requests can still carry data in the URL; the 2048-character cap limits that channel, it does not close it.

## Run

```bash
AGENT_NAME=researcher AGENT_POLICY="$PWD/security/agent-policy.yaml" \
  mitmdump -s security/adapters/proxy/readonly-web.py --listen-host 127.0.0.1 --listen-port 8080
```

One proxy process per agent (or per agent user). Bind it to localhost (C-B4). Point the agent at it with `HTTPS_PROXY=http://127.0.0.1:8080` and the CA bundle variables your runtime uses (`NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`).
