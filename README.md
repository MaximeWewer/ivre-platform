# ivre-platform

Hardened container images and a Helm chart to watch what a network exposes: a scanner that never leaves its perimeter, and [IVRE](https://github.com/ivre/ivre) to store and browse the results.

- **Distroless and non-root**: no shell, package manager, pip or compiler in the images.
- Works with a read-only root filesystem. No Linux capability, except `NET_RAW` for a SYN scan.
- Python packages, tools, Nuclei templates and base images are pinned by hash. IVRE follows its main branch.
- The scanner refuses to start when a target is outside of its perimeter.
- No default password, and no account to create with single sign-on.

This is not an official project of IVRE, ProjectDiscovery or Nmap.

| Image | Content |
| --- | --- |
| `ghcr.io/maximewewer/ivre` | IVRE: web interface, command line, import of scan results |
| `ghcr.io/maximewewer/scanner` | naabu, Nmap, dnsx, httpx, tlsx and Nuclei, behind a perimeter guard |

They are released together, under the same version. amd64 only.

## How it fits together

```text
scanner ──writes──▶ bucket or directory ──read by──▶ ivre import ──▶ MongoDB ◀── ivre web
```

The scanner and IVRE never talk to each other. The scanner only needs to **write** to a bucket; IVRE only needs to **read** it. A stolen scanner cannot read or erase the history, and holds no access to IVRE.

Each run goes under `runs/<run>/` and ends with `manifest.json`, which lists the files and their SHA-256. A run without manifest is not finished: IVRE ignores it.

## Scanner image

```bash
docker run --rm --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp --tmpfs /work:uid=65532,gid=65532,mode=700 \
  -v ./config:/config:ro -v ./results:/results -e SCAN_OUTPUT_DIR=/results \
  ghcr.io/maximewewer/scanner check
```

`check` validates the settings and sends nothing; `run` scans. Use the network of the host: behind the address translation of Docker, a scan fills the connection table and loses packets.

| File | Content |
| --- | --- |
| `/config/scope.txt` | **Perimeter that can never be left**: one network or address per line, `#` for comments. Required |
| `/config/targets.txt` | What to scan, inside the perimeter. The whole perimeter when missing |
| `/config/exclude.txt` | Addresses and networks never scanned |

Names are not accepted, only addresses: a DNS answer cannot move a scan out of the perimeter. For the same reason, HTTP redirections are never followed.

| Stage | Tool | Result |
| --- | --- | --- |
| `ports` | naabu | Open ports of each address |
| `names` | dnsx | Reverse DNS name of each address with an open port |
| `services` | Nmap | Service and version of each open port, certificates, SSH keys, page titles |
| `web` | httpx | Web servers: status, title, technologies |
| `tls` | tlsx | Certificates |
| `vulns` | Nuclei | Known vulnerabilities of the web servers. **Off by default** |

| Variable | Default | Meaning |
| --- | --- | --- |
| `SCAN_STAGES` | `ports,names,services,web,tls` | Add `udp` for the UDP services (needs `SCAN_TYPE=syn`) and `vulns` for Nuclei |
| `SCAN_TYPE` | `connect` | `syn` is faster and lighter for the targets, see below |
| `SCAN_PORTS` | `top-1000` | `top-100`, `top-1000`, `full` or a list such as `22,80,443,8000-8100` |
| `SCAN_RATE` | `1000` | Packets per second of the port scan |
| `SCAN_RETRIES` | `3` | Times naabu sends each probe; `1` for a wide and fast scan |
| `SCAN_UDP_PORTS` | 20 exposed services | Ports of the `udp` stage: DNS, NTP, SNMP, TFTP, NetBIOS, IKE, SSDP, memcached and others. Only the ports that answer are reported |
| `SCAN_RESOLVERS` | those of `/etc/resolv.conf` | DNS servers of the `names` stage. The public resolvers built in dnsx are never used |
| `SCAN_WEB_RATE` | `50` | Requests per second of dnsx, httpx and tlsx |
| `SCAN_NUCLEI_RATE` | `150` | Requests per second of Nuclei |
| `SCAN_MAX_ADDRESSES` | `65536` | A larger perimeter is refused |
| `SCAN_MAX_HOURS` | `12` | A longer run is stopped: the finished stages are published, the manifest says `partial` |
| `SCAN_NMAP_PARALLEL` | `4` | Runs of Nmap at the same time for the services; they share `SCAN_RATE` |
| `SCAN_MAX_HOST_PORTS` | `256` | Ports kept for a host that answers on more of them (lowest first) |
| `SCAN_USER_AGENT` | `ivre-platform-scanner` | Tell the owners of the targets who scans them |
| `SCAN_SOURCE`, `SCAN_CATEGORIES` | `scanner`, none | Name of the scanner and labels of the results in IVRE |
| `SCAN_NMAP_SCRIPTS` | `ssl-cert,ssh-hostkey,http-title,http-server-header,smb-protocols` | Scripts of Nmap |
| `SCAN_NUCLEI_SEVERITY` | `medium,high,critical` | Severities run by Nuclei |
| `SCAN_OUTPUT_DIR` | | Write the results in a directory instead of a bucket. `/results` is ready for a named volume; a host directory must be writable by the user 65532 |
| `S3_ENDPOINT`, `S3_BUCKET`, `S3_REGION`, `S3_ACCESS_KEY`, `S3_SECRET_KEY` | | Bucket of the results. The key only needs to write objects |

**SYN scan.** `SCAN_TYPE=syn` needs `--cap-add NET_RAW` and no `no-new-privileges` option. The scanner still runs as a non-root user: the capability is held by two copies of naabu and Nmap only, not by the script, httpx, tlsx or Nuclei. Without the capability, a SYN scan fails instead of falling back.

**Nuclei.** The templates are frozen in the image and never updated at run time. Only the HTTP templates are shipped. The tags `dos`, `intrusive`, `fuzz`, `fuzzing`, `bruteforce` and `oast` are always excluded, and the public callback server is off. A full run takes several minutes per web server.

**Stopping.** `docker stop` ends a run at once. A stopped or failed run leaves no manifest; a run out of time before the end of the port scan fails too. The scanner logs one JSON line per event.

## IVRE image

There is no shell: everything goes through `launcher.py`.

| Command | Effect |
| --- | --- |
| `web` | Web interface on port 8080. `/healthz` answers without authentication |
| `init` | Creates the missing indexes. Never deletes data |
| `import [--rebuild]` | Imports the new runs, rebuilds the view, deletes the old scans |
| `ivre <arguments>` | Any command of IVRE, such as `ivre view --count` |

| Variable | Default | Meaning |
| --- | --- | --- |
| `IVRE_DB` | `mongodb://mongodb/ivre` | URL of MongoDB. With a password, add `?authSource=<database>` |
| `IVRE_CONF` | | Python file loaded after the built-in configuration |
| `IVRE_WEB_SECRET` | | Long random string. Turns on the accounts of IVRE: needed by single sign-on and API keys |
| `IVRE_WEB_WORKERS`, `IVRE_WEB_BIND` | `2`, `0.0.0.0:8080` | Web server |
| `IVRE_IMPORT_DIR` | | Import from a directory instead of the bucket of `S3_*` |
| `IVRE_VIEW_RUNS` | `1` | Number of last runs shown in the web interface |
| `IVRE_KEEP_DAYS` | `90` | Days of scan history kept, `0` to keep everything |

IVRE is built from the last commit of its `master` branch, without any patch: each build follows the branch, and `ivre version` shows the commit. A release records the commit it was built from in its notes. Build with `--build-arg IVRE_REF=<tag or commit>` to stay on a given version. The Python dependencies stay locked by hash. Differences with a standard IVRE:

- One process serves the interface and the API, with gunicorn, instead of nginx, uWSGI and DokuWiki.
- The view holds the last run only, so a closed port disappears from the interface. The history stays in the scan database: `ivre scancli`.
- The interface asks `ivre.rocks` for the last version from the browser: a content security policy keeps the browser on your server.
- Geolocation data is not downloaded. `ivre ipdata --download` works when `/data` is a volume and the pod reaches Internet.

**Single sign-on** is off unless `IVRE_JWT_JWKS_URL`, `IVRE_JWT_ISSUER`, `IVRE_JWT_AUDIENCE` and `IVRE_JWT_ROLES` are set, for a reverse proxy that signs a JWT, such as Teleport. Every request then needs a valid token or an API key of IVRE, static files included. Accounts are created at the first login. `IVRE_JWT_ADMIN_ROLES` lists the roles of the proxy that administer IVRE, checked at each request. A user header sent by the client is never trusted.

## Kubernetes

| Chart | Documentation |
| --- | --- |
| `oci://ghcr.io/maximewewer/charts/ivre` | [charts/ivre](charts/ivre/README.md) |

The scanner has no chart: it belongs on a machine of its own, outside of the cluster that holds the results.

The database is either your own MongoDB, given as a URL in a Secret, or a replica set that the chart asks from the [MongoDB Controllers for Kubernetes](https://github.com/mongodb/mongodb-kubernetes) with `mongodb.community.enabled`. The operator must be installed and watch the namespace. Its images can be pinned by digest with `mongodb.community.images`, and only the pods of IVRE reach the database.

## Docker Compose

```bash
docker compose up -d
docker compose --profile import run --rm import   # imports ./results
```

The web interface listens on <http://127.0.0.1:8080>, without authentication.

## Development

```bash
make images test          # build, scan a test network in both modes, import and check the results
make test-kind            # install the chart in a temporary kind cluster, with your own MongoDB then with the operator
make lint template kubeconform lint-images docs
images/ivre/update.sh          # regenerate the lock file when the dependencies of IVRE change
images/scanner/update.sh       # move to the last release of each tool
```

Two workflows, both started by hand: `release images`, then `release charts`. The chart takes the last release of the images as its `appVersion`.

## Verify

```bash
gh attestation verify oci://ghcr.io/maximewewer/ivre:latest --repo MaximeWewer/ivre-platform
```

## Licence

The files of this repository are under the licence in [`LICENSE`](LICENSE). IVRE is under GPL-3.0-or-later. naabu, dnsx, httpx, tlsx, Nuclei and its templates are under the MIT licence, Nmap under the Nmap Public Source License.
