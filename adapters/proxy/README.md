# Proxy adapter (optional): read freely, guard sends

**Optional, and off by default** (`features.egress_proxy: off` in the policy; fleet launchers read it with `tools/feature.py egress_proxy`). The policy hook already guards what an agent sends through its tools and shell commands. The proxy is the only control that also sees what a **program the agent wrote and ran** sends, so it is recommended for unattended hosts.

`readonly-web.py` is a [mitmproxy](https://mitmproxy.org) addon. It reads the same `security/agent-policy.yaml` through `tools/_policy.py` and uses the hook's own send rules (`tools/_send.py`):

- **send_guard**: `GET` and `HEAD` go anywhere (reading is free). Other methods and request bodies go only to hosts in the agent's `network.send_to`. So does data smuggled in a URL: an over-long query, a long encoded query value, or any query to an exfil-service host. URLs over 2048 characters are blocked.
- **secret_scan**: secret formats (`patterns/secret-patterns.txt`) in the URL or request body are blocked, even to `send_to` hosts.
- **downloads**: a dangerous file type (`patterns/dangerous-extensions.txt`) by URL path or `Content-Disposition` file name is blocked unless the URL starts with a prefix in the approved-downloads file.
- Each of the three honours the agent's `features:` state: `on` blocks, `off` skips, `monitor` lets the request through and logs `"would"`.
- Hosts in `PROXY_IGNORE_HOSTS` (default `api.anthropic.com,*.anthropic.com`) pass through untouched, so the harness's own model traffic is never inspected.
- Every decision is one JSON line in `<audit dir>/proxy-<agent>.jsonl` (or `PROXY_LOG`), tagged with its feature. The first request to a host each UTC day prints `NEW DOMAIN <host>`, which is what you review weekly.

## Requirements and trade-offs

- **mitmproxy** is needed for the proxy process only, not by the rest of the baseline; the tests import the addon without it. Pin and hash it like any other dependency.
- **The agents' environment must trust the mitmproxy CA**, otherwise HTTPS fails or is not inspected. Trust it only in the agent users' environment (per-process CA bundle variables), never machine-wide for humans, and protect the CA key: it can impersonate any site to those users.
- Traffic that does not go through the proxy is not covered. Point the agent at it with `HTTPS_PROXY`/`HTTP_PROXY`, and add an OS firewall rule that lets only the proxy reach the internet for the agent users.
- `GET` requests can still carry a little data in the URL; the length and encoding limits narrow that channel without closing it.

## Run

```bash
AGENT_NAME=researcher AGENT_POLICY="$PWD/security/agent-policy.yaml" \
  mitmdump -s security/adapters/proxy/readonly-web.py --listen-host 127.0.0.1 --listen-port 8899
```

One proxy per agent (or per agent user), bound to localhost (C-B4). In the agent's launcher set `HTTPS_PROXY=http://127.0.0.1:8899`, `HTTP_PROXY=http://127.0.0.1:8899`, `NO_PROXY=localhost,127.0.0.1`, and the CA bundle variables your runtimes read: `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`, plus `NODE_USE_ENV_PROXY=1` for Node.

No installer script is shipped yet: whether to run the proxy fleet-wide is a deployment decision.
