# balCTL agent (VM heartbeat)

Agent 428 supports account-owner custom log files under `/var/log`. The logging service follows new lines using the configured upload interval and stages batches before saving file offsets. See [Vault-backed logging](../docs/VAULT_LOGGING.md).


**Last updated:** 2026-12-10

Operator guide: [Getting started](https://docs.serversctl.com/books/getting-started)

## Job queue

Agent v424 supports a native WHM migration with DNS cutover and source removal disabled. It asks WHM to copy the account without Live Transfer or DNS updates and checks the account's own restore entry in the WHM session log before reporting completion.

Agent v431 checks and refreshes the administrator-prepared Curated Lists IPv4 set in signed jobs. It verifies the active SSH port and the dedicated firewall rule before applying temporary set members. Setup remains an administrator operation.

Agent v1.1.435 applies IPv4 CIDRs from the SSH threat feed as timed nftables interval rules in its own runtime table. It honours per-server IPv4 exceptions and preserves the 512-entry individual-address list.

Agent v1.1.433 fixes the firewalld IP set lookup used by **Check setup** on the Curated Lists tab.

Agent v1.1.434 uses a dedicated runtime nftables table for the SSH threat feed when firewalld protects its own table from direct changes.

Agent v1.1.436 checks signed console grants and confines OpenLiteSpeed web restores to the selected document root. It preserves symlinks within that root. Updates verify the signed manifest and channel metadata, and transfers pass bearer credentials through curl's standard input.

Agent v430 reports the active SSH port when a single listener port is identifiable, including systemd socket activation. UFW and firewalld can apply a source-only IPv4 deny through the signed firewall jobs. Source-only denies require one IPv4 address and carry no port or protocol.

Agent v427 packages WHM migrations in a dedicated per-run directory, checks for every database WHM assigns to the source account, and restores after checking that the HTTPS download matches the original cPanel package. A WHM restore success entry is required before Migrate reports completion.

Each member has its own inbox in `node_jobs` (`node_id` + `status`). Heartbeat asks only “any **pending** jobs for this agent?” — it does not scan other members. Finished jobs (`completed` / `failed`) are kept for **30 days** for the member Activity list, then pruned. Rows still referenced by a backup snapshot, replication/restore run, or similar restore pointer are kept even after 30 days. Pending and running jobs are never pruned. An index on `(node_id, status, created_at)` keeps the inbox lookup from reading the whole per-agent archive.

**Community vs Pro persist:** Community agents still POST heartbeats (jobs, abort hints). The Worker stores only a compact snapshot on `nodes.last_payload` and returns `heartbeatIntervalSec: 15`. Unchanged snapshots inside that window skip the D1 `UPDATE`. Pro/trial keep the full (size-capped) payload and ~30s health samples.

Agent v417 adds the signed `cpanel_dns_cluster_sync` job. ServersCTL queues it for a protected cPanel account on an online replication member, which runs cPanel’s `dnscluster synczone` for that domain. Before syncing, the agent checks that the latest SOA serial serves the expected active IPv4. After syncing, it verifies the serial and public address records on the local server and the DNS peers. DNS-only nameservers do not need a ServersCTL agent. Agent v418 allows time for peer updates and verifies any newer serial that cPanel publishes consistently.

## Publish discipline (mandatory for Codex / Cursor agents)

**Default:** we only update **staging** and the **development** agent channel during soak. Production and stable agent versions stay **untouched**.

| Channel | R2 folder | When to publish |
|---------|-----------|-----------------|
| **Development** | `download-serversctl/development/` | Lab VMs on `staging.serversctl.com` — **only folder you may upload during normal work** |
| **Production** | `download-serversctl/production/` | Customer fleet — **do not upload during soak**; promotion only after merge to `main` |
| **Stable** | `download-serversctl/stable/` | Break-glass pinned fleet — **never touch** unless operator explicitly requests |

Workflow during soak:

1. Bump `AGENT_VERSION` and run tests.
2. Load the private `AGENT_RELEASE_SIGNING_KEY`; run `npm run pack:agent`.
3. Verify the zip contains the signed manifest plus both pinned public keys.
4. Commit `agents/agent.zip` and its marker with the source; push `staging`.
5. Upload `agent.zip` to `development/` **first**, then publish
   `balctl-agent-version.txt` **last**. Deploy staging runs
   `scripts/publish-development-agent.mjs`, which reads the R2 marker and
   refuses to upload a version lower than or equal to the one already
   published. A lower version fails that step. An equal version is left
   untouched so a later panel deploy cannot overwrite it.
6. Purge only the development URLs and verify CDN version, lab update,
   heartbeat version, and a harmless signed job.

The complete signing, migration, promotion, verification, rollback, and key
rotation procedure is [`docs/AGENT_RELEASE.md`](../docs/AGENT_RELEASE.md).

`AGENT_VERSION` in `balctl_heartbeat.py` is 419. Agent 419 reads WHM’s structured local-restore session ID and waits for cPanel to finish before checking the restored account. The agent holds cPanel DNS clustering during that restore so ServersCTL handles cutover after verification. Agent 416 writes a guest-network vendor snippet when the Worker queues `pve_guest_net_snippet`: the payload is the cloud-init body, datastore snippets directory and filename. The agent never stores the snippet catalogue. Agent 415 downloads a Proxmox OS image when the Worker queues `pve_os_image_fetch`: the payload is the publisher HTTPS URL, checksum and destination path. The agent never stores the distro catalogue. Agent 414 collects cPanel Apache `access_log` and `ssl_access_log` (same opt-in as nginx/OpenLiteSpeed access logs) so Security notices can classify wp-login, xmlrpc and sensitive-file probes on EasyApache hosts the way Looking Glass nginx hosts already do.
Heartbeat cPanel service probe includes optional DNS units (`named`, `bind9`, `pdns`) and only reports them when systemd has loaded the unit, so Cloudflare/external DNS hosts are not treated as a missing nameserver.
`cpanel_whm_create_account` runs local `whmapi1 createacct` on the member (JSON stdin, so the password is not a process argument) and returns no password field. The Worker queues that job once per create-account request and settles the parent only from that child. A WHM error that says the account already exists is success only when `listaccts` shows that same user and domain; a DNS zone that already exists for a different account is a failure. Cloudflare does not open port 2087.
`cpanel_whm_account_action` runs the Accounts-tab WHM calls on the member: suspend, unsuspend, terminate, password, package, summary, package list, session, backup, and AutoSSL with no domain. The password goes to `whmapi1` on JSON stdin and is redacted from errors.
`ols_standby_teardown` removes an OpenLiteSpeed replication copy on the target: the virtual host, `/var/www/<vhost>` and the named databases. The Worker queues it only when Remove protection asks to delete the standby copy.
`AGENT_VERSION` in `balctl_heartbeat.py` is 414. Agent 414 ships cPanel Apache access and SSL access log sources. Agent 413 asks the new server whether a moved site answers there. Agent 412 reads HAProxy TLS-terminating `bind` configuration, including custom PEM files, certificate directories, relative `crt-base` paths, and `crt-list` entries. The heartbeat can therefore distinguish local TLS termination from HTTPS pass-through and report the earliest configured certificate expiry; an unreadable configured certificate is reported as an error instead of being mistaken for pass-through. Agent 411 applies logging source changes in-process. Enabling access, authentication, or mail logs no longer restarts the collector or drops the live stream; the updated source policy is rediscovered on the next collection loop. Agent 410 transparently opens a fresh HTTPS connection and retries the same idempotent live-log batch once when a vault keep-alive socket has expired. A routine remote close therefore does not briefly mark collection disconnected or spool a batch; a second transport failure still follows the normal disconnected/spool path. Agent 409 keeps current file-log lines moving while older bytes upload as catch-up batches for indexing into the same stored timeline. Catch-up work is round-robin, one bounded 8 MiB chunk per poll, so one large or failing cPanel/Apache error log cannot hold every source behind it for hours. A failed catch-up upload remains queued and is reported through heartbeat status without preventing new lines from using live ingest. Chunk boundaries no longer skip a complete line when the saved offset already ends on a newline.
Historical release notes follow; the version number in each entry describes that release.
`AGENT_VERSION` in `balctl_heartbeat.py` is 406. Agent 406 fixes `openlitespeed.site_remove`: it resolves the panel account to the real virtualHost block by exact vhost name, then an exact listener map domain or vhconf directory, then the www./apex variant, and also removes any other vhost that shares the same vhconf file (for example `www.vpsservers.xyz` and `vpsservers.xyz`). An ambiguous match, or a run that removes no virtualHost block, fails the job without touching anything. Listener map lines are matched by exact vhost token. Certificates are planned as whole units: a Let's Encrypt lineage is removed with `certbot delete --cert-name` (falling back to removing its live, archive and renewal entries together) and a plain key/cert pair is removed together, and either is kept whole when any listener keyFile/certFile, other vhost vhconf or inline block references it; system CA bundles and the OLS example cert are never deleted. Every run returns per-step results, also on failure, and clears the cached OLS inventory, SSL and schema-mapping sections so the next heartbeat no longer lists the site. `lshttpd -t` now fails only on ERROR/CRIT lines, because OLS exits 1 whenever it logs a warning. Agent 405 adds `openlitespeed.site_remove`: it removes the virtual host and its listener maps from `httpd_config.conf`, deletes the vhost conf directory, deletes certificate files only when no remaining vhost or listener references them, deletes the document root unless it is a protected system path or shared with another vhost or context, optionally drops the ticked databases and users that only exist for those databases, then runs `lshttpd -t` and a graceful reload. The configuration change is rolled back if the test fails. Agent 404 also does a bounded leftover scan of `/var/www`, `/home`, `$SERVER_ROOT`, and `/opt` for known app configs whose schema is not found under a resolvable docroot, and only attaches a vhost when the config path or siteDomain identifies that vhost. Unresolved vhosts include raw `docRoot`/`vhRoot` from vhconf for diagnosis. Agent 403 expands `$VH_NAME` (and `$VH_ROOT` after that), falls back to on-disk roots such as `/var/www/<vhost>` when vhconf docRoot does not resolve, and scans the parent of `public`/`html`/`httpdocs` plus one bounded subdirectory level so Laravel `.env` files and WordPress in a subfolder are found. Agent 402 maps MariaDB schemas to OpenLiteSpeed vhosts and contexts by reading known app configs under each resolvable docroot (WordPress `wp-config.php`, Laravel `.env`, Flarum `config.php`, and common PHP config arrays). The mapping (`vhostName`, `siteDomain`, `webRoot`, `sourcePath`) is attached to both `database_discover` results and the heartbeat database inventory. Passwords and other credentials are never sent. Agent 401 adds `openlitespeed.site_ssl_renew`: it detects certbot or acme.sh, renews one site certificate (`--force-renewal` when forced; never a host-wide renew), reloads OpenLiteSpeed with `testFirst`, and re-reads the cert cache. Agent 400 chooses the firewall command set from the live OS family: `_is_debian_like()` runs UFW for enable, disable, and rule changes, including when leftover iptables rules exist; `_is_rhel_like()` runs firewalld, including when a leftover `ufw` binary is present. Active CSF still wins on either family. A queued `osFamily` is used only when live detection does not know the OS. Agent 399 places a UFW rule comment after the rule (`ufw allow … comment …`). While the firewall is off, the panel keeps rule edits. `firewall.enable` applies that `rules` list before `ufw --force enable`, and after firewalld has started, and ignores a rule that already exists. `firewall_rule_edit` deletes the previous rule and adds the replacement. Agent 398 keeps vault-backed logging and adds time-limited MCP console identities. The AI client never connects to the host: the managed server agent opens the existing outbound console WebSocket and exposes a bounded root shell only when Console access is on for that connected app and pool. A locked `sctl_*` lifecycle identity is created and removed with the relay session. Reports are redacted by the server agent and uploaded directly to the selected Storage Pool. The compatibility archive remains available for the already-deployed 386 updater; both archives install identical agent 398 source. See [`docs/VAULT_LOGGING.md`](../docs/VAULT_LOGGING.md) and [`docs/CLOUD_AGENTS.md`](../docs/CLOUD_AGENTS.md). The signed development archives are packed as described in [`docs/AGENT_RELEASE.md`](../docs/AGENT_RELEASE.md).
Agent v364 keeps HAProxy `svname=FRONTEND` rows and copies `hrsp_1xx` through `hrsp_other`, `rtime`, and `ttime` into traffic stats. Older agents still omit those fields until they update. v364 also reports SSH as active when `ssh.socket` or `sshd.socket` is listening, so Ubuntu 24.04 socket activation is not shown as inactive while the socket is up. A stopped socket stays inactive.
Agent 1.1.437 sends each current log batch ahead of the backlog and continues sending the oldest queued batches in order. Catch-up uploads keep their normal acknowledgement and retry behavior.

Agent v362 defaults a ZFS send to a full stream, refuses an incremental receive when the destination dataset is missing, prunes `sctl-*` snapshots, and reports whether `vmbr0` and the failover route are up before a block move. The signed `agents/agent.zip` and `balctl-agent-version.txt` stay on the previous bundle until `npm run pack:agent` runs with the release key. Do not publish the version marker ahead of that zip.

Agent v361 reports Galera as enabled only when the running database explicitly returns `wsrep_on=ON`. A leftover `60-galera.cnf`, `grastate.dat`, or `gvwstate.dat` remains available as recovery evidence but cannot create a Galera tab or enroll ordinary OpenLiteSpeed/MariaDB hosts into a false cluster. A successful SQL probe returning `wsrep_on=OFF` also clears the old sticky detection marker so previously misclassified hosts heal on their next heartbeat.
Agent v360 skips the first `dnf`/`apt` pending-update listing so enroll is not blocked on slow mirrors, and a timed-out package check reports an error instead of crashing `balctl-heartbeat`.
Agent v359 attaches unique-schema table counts to cPanel-managed MariaDB heartbeat inventory (same `information_schema` grouping as OpenLiteSpeed, with a datadir file-count fallback) so pool Overview does not show **0 tables** when WHM databases exist.
Agent v358 prefers the live MariaDB error log (`SHOW VARIABLES` `log_error`, `/var/log/mysql/error.log`, `mariadb.service` journal) over leftover Oracle MySQL 8 datadir `.err` files, and scores tails against heartbeat version and uptime.
Agent v356 reports `host.zfs` (zpool list) and runs `compute_zfs_send` / `compute_zfs_finalize` for Compute Replicate. The ZFS send stream uses SSH data parts only (chunk 0 remains the migrate qemu-server.conf channel). Migrate still uses the directory-storage disk stream (`compute_migrate_*`).
Agent v354 logs source hashing and destination SHA-256 verify so the panel is not silent after the last disk byte. The live transfer graphic shows **Verifying received disk** while that hash runs.

Agent v353 rewrites dest `ipconfigN` `gw=` to the destination host vmbr0 IPv4 when installing the qemu-server conf, then runs `qm cloudinit update`.

Agent v352 still writes Proxmox standalone migrate disks **directly onto the destination PVE directory datastore**. Before any disk chunks, the source agent sends `/etc/pve/qemu-server/<vmid>.conf` as SSH chunk 0. After a successful migrate the source agent **renames** that conf so the original guest leaves `qm list` (disks stay until the operator approves delete). Compute never lists both copies. cPanel, OpenLiteSpeed, Galera and generic Linux SSH copies still use `/var/lib/balctl/replication/incoming`.

Agent v336 closes the August security review findings. Destructive catalogue
commands can no longer bypass signed confirmation by using the `run_command`
wrapper; official OpenLiteSpeed and cPanel installers are downloaded fully over
verified HTTPS before execution; console relays validate the WebSocket accept
key and enforce protocol, frame-size, and session-duration limits; failure
details are redacted before logging or upload; and systemd uses SIGTERM so the
agent can complete its bounded graceful shutdown.

Agent v337 reports firewalld services, ports, and rich rules from every active
zone, rather than showing only the default zone. Rules outside the default zone
remain read-only in the UI to avoid deleting a similarly named rule from the
wrong zone.

Agent v304 retains every database schema summary in the stored heartbeat, with
only verbose table evidence eligible for adaptive trimming. Its Galera
compatibility inventory also recognises Wordfence Login Security
`*_wfls_role_counts` MEMORY tables as disposable cache tables; other
non-InnoDB tables continue to require operator review.

Agent v305 samples database service and wsrep health on every heartbeat rather
than caching the whole result for five minutes. After a reboot, successful SQL
and current Primary/Synced/ready evidence immediately supersede an early
systemd activation sample, preventing a healthy member from remaining shown as
offline after it has rejoined.

Agent v308 keeps database enumeration separate from application matching: a
WordPress credential that can list several schemas no longer falsely links all
of them to its vhost. Only the database named in that application's config is
linked to the exact site path. Agent v307 keeps every database schema and exact
OpenLiteSpeed sub-install mapping in discovery completions without duplicating
the large per-table catalogue already retained in heartbeat telemetry. This prevents successful
passwordless/socket discovery from being stored as a truncated preview and
displayed as an empty database inventory. SQL access continues to try local
credentials first, then `BALCTL_DATABASE_ROOT_PASSWORD` in
`/etc/balctl/agent.env`, then application credentials discovered from configs.

Agent v309 learns its permanent control-plane member ID from the authenticated
heartbeat response, stores it as `BALCTL_NODE_ID`, and supplies it on Pool
Storage requests. Hostname remains a display and matching label, so separately
enrolled HAProxy balancers may deliberately use the same OS hostname without a
storage request being assigned to the wrong member. Older agents are resolved
by a unique enrolled source address when possible; ambiguous requests fail
without writing data and should be resolved by updating the agent.

Full runbook: [`docs/STAGING.md`](../docs/STAGING.md) · [`docs/DEPLOY.md`](../docs/DEPLOY.md) · [`docs/AGENT_UNINSTALL.md`](../docs/AGENT_UNINSTALL.md)

## Public source mirror + bug reports

Shipped agent source is mirrored to **[github.com/ServersCTL/Agent](https://github.com/ServersCTL/Agent)** (public read-only). Customer bug reports use the in-app Support hub; GitHub Issues is optional. VM self-update still uses R2 CDN channels above — not GitHub.

After bumping `AGENT_VERSION` and `npm run pack:agent`, publish to R2 then run:

```powershell
npm run sync:public-agent
```

Bootstrap the public repo with issue templates only (no `.py` files yet):

```powershell
npm run sync:public-agent:seed
```

Requires the `ServersCTL/agent` repo on GitHub and `GH_TOKEN` with `repo` scope (or create the repo manually first).

---

## Changelog

Agent v348 extends compute disk finalize with `replaceExisting`: a replica refresh unlinks the destination volume before placing the newly copied disk, so scheduled replicate ticks can overwrite the same dest VMID. Migrate still refuses to clobber an existing dest volume.

Agent v347 adds the **`qemu_guest_agent_install`** job. When a virtual machine itself runs the serversctl heartbeat agent (typically enrolled in a generic Linux pool while its hypervisor sits in a Compute pool), the Compute panel matches the VM to that member (assigned IPAM address first, exact hostname fallback) and shows an **Install guest agent** action in the workload deck; without a match the action stays hidden. The job installs `qemu-guest-agent` via `apt-get` or `dnf`/`yum`, enables and starts the service, and is idempotent — an already-installed agent just gets its service (re-)enabled. If the service cannot activate, the result carries a hint that the PVE `agent` device is likely disabled and the VM needs a power cycle.

Agent v346 adds **guest console launch commands** to the member console relay. A console session hint may now carry a server-chosen argv (`command`); the agent execs it on the PTY instead of the default root login shell. The agent enforces a hard allowlist — only `qm` and `pct` are accepted — so a Compute pool can open `qm terminal <vmid>` (QEMU serial) or `pct console <vmid>` (LXC) guest consoles through the existing authenticated relay. Anything else falls back to the login shell. Transport, tokens, idle/expiry limits and audit are unchanged.

Agent v345 adds the **compute standalone direct migration** job family for Proxmox VE hosts enrolled in a Compute pool: `compute_migrate_prepare`, `compute_migrate_authorize`, `compute_migrate_send`, `compute_migrate_finalize`, `compute_migrate_revoke`, plus v352 `compute_migrate_hide_source` and `compute_migrate_destroy_source`. The Worker orchestrates a cold migration of a stopped QEMU VM's file-based dir-storage disk; the source agent resolves the volume with `pvesm path`, hashes it, and streams it straight to the destination host over the existing restricted SSH pattern (ephemeral ed25519 key, source-IP-pinned forced `--receive-replication-chunk` command, per-chunk + final SHA-256, short-TTL session, automatic key revocation). Agent v351 installs the guest's qemu-server `.conf` on the destination as the first SSH payload; v352 renames the source conf after success so only the live destination guest remains in inventory. Finalize still patches `onboot` and Follow Me after the verified disk lands. Disk bytes never traverse the control plane. Session coordination uses `/api/agents/compute-migration-sessions/…`.

Agent v344 adds the Cloud Standby certificate handoff for externally authoritative Cloudflare domains. The receiving agent creates and persists a domain-bound Let's Encrypt DNS-01 order with cPanel's bundled ACME runtime, returns only `_acme-challenge` values to the Worker, resumes that exact order after the Worker publishes them, verifies every expected value on every authoritative nameserver, and then installs the resulting public certificate through WHM. Certificate material is passed to cPanel using WHM's JSON input mode so PEM `+`, `/`, `=` and line breaks remain exact. The agent requests a graceful cPanel web-server reload after installation, and the direct readiness probe allows a short activation window before it records TLS failure. ACME account, order, certificate and private-key state never leaves the receiving server. A matching certificate with at least 30 days remaining is cached root-only and reinstalled after later restores so scheduled replication cannot consume Let's Encrypt issuance limits. Native cPanel DNS domains continue to use `autossl_check` directly.

Agent v334 uses cPanel's normal full account workflow: fresh `pkgacct USER
/home`, encrypted agent transfer (with Pool Vault fallback), then normal
`restorepkg`. It never passes `--use_backups` and does not dump, import, remap or
block on individual databases. After cPanel finishes, it compares the database
dumps named in the package with cPanel's reported account inventory and returns
a read-only passed/warning report.

Agent v333 requires and hash-verifies every support module and both pinned
public keys before an install can report success, preventing a heartbeat script
from advertising the new version while its signed-job trust files are absent.

Agent v332 preserves the exact packaged bytes of both fingerprint-pinned PEM
trust anchors during install and self-update, and restores them from the signed
agent module when a legacy updater has normalized their line endings. The control
plane also rejects remote self-update requests from pre-v321 agents with a
manual secure-bootstrap instruction instead of leaving an impossible signed
job queued indefinitely.

Agent v330 trusts OpenSSL's exit status for Ed25519 verification instead of requiring one version-specific success phrase. OpenSSL 3 returns status 0 with `Signature Verified Successfully`; older builds may print `Verified OK`. A failure status remains fail-closed regardless of stdout text.

Agent v329 validates the exact signed claim payload carried by the Worker before passing those bytes to OpenSSL. Every identity, payload hash and validity claim must equal the independently checked envelope fields, while the signature no longer depends on Python and JavaScript producing byte-identical JSON.

Agent v328 adds OpenSSL's required `pkeyutl -rawin` mode to both Ed25519 verification paths. This makes signed release manifests and signed job claim envelopes verify correctly on OpenSSL 3 hosts instead of failing closed after the key and payload checks have already passed.

Agent v325 completes the signed-control-plane hardening: allowlisted urllib downloads now use a no-redirect opener so every redirect target is validated before any request, vault curl downloads reject redirects, signed job replay IDs remain protected until envelope expiry, log redaction fails closed, WHM relay parameters are allowlisted per function, and manifest members must remain inside the extracted bundle. The Worker requires a dedicated `AGENT_JOB_SIGNING_KEY`, and agents verify those envelopes with the separate fingerprint-pinned `agent-job-public.pem`; the release-signing key is never reused for job authorization.

Agent v315 safely adopts user-approved matching baseline aliases into the bounded ServersCTL block during managed-route onboarding. It preserves unrelated names and comments and applies the same adoption to Debian/Ubuntu's persistent cloud-init template, preventing duplicate routes without replacing the member's complete baseline file.

Agent v314 serializes package-list refresh and update jobs on each member, so separate heartbeat job threads cannot run apt/dnf concurrently. The control plane also rejects a second pending or running package job for the same member. When an external apt process keeps a lock, the failure reports the holder's PID, age, state and command. Agent v313 added the three-minute retry for Ubuntu/Debian's separate package-list lock; v312 added complete repository diagnostics and transient download retries. No repository or package-manager lock is silently disabled, removed or changed.

Agent v311 replaces block-only private-route deployment with a reviewed complete-file transaction. The control plane generates one canonical source document, renders the exact endpoint-specific `/etc/hosts` file, and binds both the complete document and current live/persistent SHA-256 fingerprints into the approval. Before writing, the agent renames `/etc/hosts` and, on Debian/Ubuntu, `/etc/cloud/templates/hosts.debian.tmpl` to operation-versioned `.previous` files. It installs the approved complete template and matching live file, verifies their hashes and every configured route, rolls back immediately on failure, retains successful backups for managed restore, and enforces the approved complete document after reboot. RHEL-family cloud-init systems retain the `99-serversctl-host-routes.cfg` persistence override. The complete file content is also available to the authenticated review UI; when the account has Pool Storage, fresh `hosts_file` Configuration Discovery versions are queued for `/etc/hosts` and the Debian/Ubuntu template after successful deployment or cutover.

Agent v310 adds a read-only snapshot of Debian/Ubuntu's persistent cloud-init hosts template (`/etc/cloud/templates/hosts.debian.tmpl`) to the host-route heartbeat. The control plane uses this alongside the live `/etc/hosts` observation to surface existing unmanaged RFC1918 mappings across an HAProxy pool and its linked backend pools; discovery does not adopt, rewrite, or delete those entries.

Agent v303 rejects configuration filenames such as `vhconf.conf` when deriving application domains and keys non-domain OpenLiteSpeed vhosts by their vhost directory, preventing unrelated vhosts from sharing a version history. Agent v302 resolves relative OpenLiteSpeed `vhRoot` values against the server root before enforcing document-root safety during vhost config deploys. Agent v301 deploys the exact selected OpenLiteSpeed configuration artifact from a multi-file Configuration Discovery snapshot, rather than guessing from filenames. Agent v300 deduplicates Configuration Discovery artifacts by canonical identity before cache comparison and upload, so filesystem aliases cannot create two versions of the same production config in one run. Agent v299 publishes the complete Configuration Discovery scan and archive counters together in its terminal progress update, preventing the Storage Pool panel from combining a stale partial scan count with the final archived-file count.

Agent v297 installs `balctl_galera_probe.py` beside the heartbeat daemon during both first enrolment and self-update. Agents upgraded by a pre-v297 updater detect and repair the missing helper from the authenticated channel bundle on first start, so MariaDB/Galera telemetry and the Galera member tab cannot silently disappear after installation.

Agent v296 authenticates development-channel bundle and version downloads with the enrolled node secret. This lets a private-only node make its first staging download through an unknown NAT egress address without treating a shared RFC1918 address as identity; subsequent downloads remain restricted to source addresses stored on that exact node.

Agent v295 keeps Debian/Ubuntu persistence limited to the bounded block in `/etc/cloud/templates/hosts.debian.tmpl`; it does not create the `99-serversctl-host-routes.cfg` override there and removes an exact legacy ServersCTL override left by v294. RHEL-family systems retain the override because they do not use Debian's hosts template. Agent v294 introduced transactional persistence of the bounded managed-route block in Debian/Ubuntu's template and live `/etc/hosts`.

Agent v293 verifies the merged persistent cloud-init configuration after installing the ServersCTL override; an override file that exists but is superseded by a later fragment now fails route deployment instead of falsely reporting reboot safety. Agent v291 rejects a reviewed managed-host deployment if the target `/etc/hosts` fingerprint changed before the agent began the write, returning a no-write `HOST_FILE_CHANGED` result for a fresh review. Agent v290 includes the bounded MariaDB service journal in failed Galera bootstrap and rejoin jobs, so the recovery workflow reports the actual wsrep/service fault instead of systemd's generic “see journalctl” message. Agent v289 makes `/var/lib/balctl/host-routes.json` an active reboot safeguard without delaying the control-plane channel behind cloud-init: the heartbeat service starts normally, atomically reapplies the validated bounded block before its first heartbeat, then repeats the repair checks during the boot window and every five minutes thereafter. Apply/restore transact the saved desired-route state with `/etc/hosts`, so rollback cannot reintroduce a superseded mapping on the next boot. Agent v282 refreshes the heartbeat route cache after every successful managed-host apply, restore, or explicit inspection so a verified cutover cannot be overwritten by the preceding five-minute heartbeat snapshot. Agent v268 adds **`BALCTL_DATABASE_ROOT_PASSWORD`** in `/etc/balctl/agent.env` as a single fallback after socket/debian.cnf SQL auth fails (no retry loop), Galera tab controls to save/clear that password, and **`galera.bootstrap`** / **`galera.rejoin`** cluster recovery jobs. Agent v267 includes the complete post-write host-route probe in a successful `host_routes_apply` result so the control plane can refresh live drift state immediately without scheduling a second scan. Agent v266 automatically restores the operation-scoped `/etc/hosts` backup when route verification fails and adds the explicit `host_routes.restore` recovery command. Agent v265 adds the read-only `host_routes_inspect` job so the panel can refresh member route observations without writing `/etc/hosts`. Agent v264 caches `/etc/hosts` locally (re-read only when the full-file SHA-256 changes), exposes `fullFileSha256` in heartbeat, registers `hosts_file` in Configuration Discovery for Storage Pool versioning, and updates the discovery cache map on change. Agent v259 adds managed host mapping probe fields (`managedBlockHash`, `cloudInitDetected`, `capabilities.managed_hosts`) and operation-scoped `/etc/hosts` backups for coordinated failover. Agent v258 reports private IPs and `/etc/hosts` route entries in heartbeat as `hostRoutes`, and adds explicit `host_routes_apply` jobs. The apply job writes only the bounded `# BEGIN ServersCTL managed host routes` / `# END ServersCTL managed host routes` block, backs up `/etc/hosts`, stores `/var/lib/balctl/host-routes.json`, and verifies names with `getent hosts`.

Agent v253 forces HTTPS Cloud Standby restores onto the control-plane supplied standby account IP with WHM `setsiteip`/`changeip` and verifies `listaccts` before reporting restore success.

Agent v232 makes **curl `--upload-file` + `--resolve`** the primary direct-stream vault upload for on-disk backup archives (proven TLS when bypassing Cloudflare). Operator-cancelled jobs are signalled on heartbeat via **`abortJobIds`**; the agent stops chunk/stream uploads within ~2s. **`systemctl stop`** SIGKILLs after 15s (no 60s upload drain).

Agent v231 fixes **TLS verification when connecting to vault origin IP** (`storageOriginIp`): direct-stream uploads now validate the certificate against the vault hostname (same as `curl --resolve`), fixing `CERTIFICATE_VERIFY_FAILED: IP address mismatch` that incorrectly forced 2 GiB backups into chunk fallback.

Agent v230 restores **direct stream** as the primary pool-vault backup upload path for on-disk archives of **any size** (single HTTPS PUT streaming from disk — no full-file RAM buffer). Live job progress reports **`bytesUploaded` / `bytesTotal`**, **percent**, and **`uploadMbps`** every ~2s during the transfer. **Chunked PUT is emergency fallback only** — when used, the agent logs **`ERROR FALLBACK`** / **`ERROR USING CHUNK FALLBACK`** to stderr/journal and sets `uploadMode: chunk` in progress (panel shows a warning). Operators should treat any chunk fallback as a bug to investigate; direct stream should work now that vault hostnames bypass the Cloudflare proxy.

Agent v229 adds **single-pass OpenLiteSpeed site backup archives** (no nested web re-tar), **byte-weighted backup progress** (`components.webBytes` / `databaseBytes` / `reusedBytes` / `uploadedBytes`), and **incremental file dedup** for `ols_web_backup` / `ols_full_backup` when the job payload sets `incremental: true` (panel enables this automatically after the first web/full recovery point). Incremental backups write `incremental-manifest.json` plus content-addressed `ols-blobs/{sha256}` members; restore reassembles the full docroot from manifest + blobs (legacy `web.tar.gz` snapshots unchanged). MariaDB remains a full dump each run.

Agent v226 streams backup tarballs to the vault with `curl --upload-file` (disk → HTTPS, no full-file RAM buffer) and falls back to chunked PUTs that read only one chunk at a time from disk.

Agent v225 (superseded for large archives by v230) briefly forced chunked uploads above 64 MiB; do not rely on that behaviour.

Agent v223 restarts `balctl-heartbeat` during enrolment after writing `/etc/balctl/agent.env`, so re-enrolling an existing VM immediately uses the new staging/production API base and secret.

Agent v316 adds the reversible **Cloudflare Lockdown** UFW/firewalld jobs. The apply job downloads and validates Cloudflare's current IPv4 and IPv6 lists, saves the original firewall configuration under `/var/lib/balctl/cloudflare-lockdown/`, applies only the operator-selected web-port groups and optional management-only SSH, verifies the result, and restores the immediate pre-run snapshot automatically on failure. The restore job returns to the original pre-lockdown firewall configuration. Agent v221 fixes `--send-to-storage` path safety so explicit files such as `/tmp/file.zip` and `/home/file.zip` can be packaged; only dangerous virtual roots and the literal filesystem root are blocked. Agent v220 adds cPanel Configuration Discovery baselines, expands firewall discovery for CSF/firewalld/RHEL iptables files, and filters nested WordPress plugin/theme, `vendor` and `node_modules` configs so application discovery keeps site-level configs instead of dependency noise. Agent v216 expands Configuration Discovery to application, runtime, container and Apache/webserver config files, with secret-safe redaction before upload and safe metadata extraction for the Object browser. Agent v214 reports a distinct `preparing` discovery phase before upload so the Storage Pool progress graphic stays aligned with scan/classify/publish stages. v211 reports live Configuration Discovery file counts while scanning and publishing Storage Pool baselines. v210 curates Configuration Discovery defaults across cron, firewall, MariaDB, PHP, SSL and systemd so server baselines do not fill Storage Pools with package/default noise. v209 keeps Configuration Discovery cron baselines clean by skipping root/user crontab spool, hidden placeholders and known package-managed `/etc/cron.d` jobs such as `e2scrub_all`, `php` and `sysstat`.

Agent v206 lets Pool Storage `storage_send_to` jobs use an optional absolute destination folder override instead of the default inbox. v197 sends the normal agent identity and binary-accept headers on Pool Storage `storage_send_to` downloads so Cloudflare/security layers treat the delivery request like other enrolled-agent traffic. v196 adds `storage_send_to` jobs so Pool Storage files can be delivered to a selected server's `/var/lib/balctl/storage-inbox` without restoring or overwriting anything. v195 adds `--send-to-storage <path>` / `--SendToStorage <path>` for local operator uploads: the agent packages a file or folder into a tar.gz, quota-checks it, and uploads it to Pool Storage through ServersCTL API Storage in chunks. v194 **auto-provisions** `BALCTL_STORAGE_API_KEY` when a backup job runs without one (`POST /api/agents/storage-api-key`); no need to open the pool Storage tab first. v193 logs **direct SSH chunk receive progress** to `/var/lib/balctl/replication/incoming/<sessionId>/receive.log` (receive runs via sshd forced-command, not `balctl-heartbeat` journal). v192 adds **OLS direct SSH replication** (`ols_replication_ssh_*` jobs) — same ephemeral-key / IP-pinned / forced-chunk security as cPanel direct sync; pool vault copy still runs in parallel. v191 runs **fresh pkgacct on every Replicate now / scheduled sync** (`--use_backups` when WHM allows — faster packaging, not incremental merge). Skipping pkgacct and reusing `/home/cpmove-*.tar.gz` is **resume-only** (`reuseExistingPackage`). v190 reports **Standby HTTPS upload/download progress** to the control plane during transfer. v189 suspends Cloud Standby copies with **`/scripts/suspendacct USER -force`**. v188 **retains** cpmove tarballs on the source after upload (no delete); v191 fixes v188 over-reuse. v187 adds **`replication_ssh_revoke`** (Worker-queued key cleanup), **`session.json`** on authorize so receive rejects unauthorized session IDs, and binds the SSH `from=` IP to the source agent’s live Cloudflare IP at pubkey registration. v186 relays member WHM API calls (`cpanel_whm_token_api`) using the Settings API token on localhost when Cloudflare cannot reach port 2087 — before falling back to root `whmapi1 listaccts`. v185 reports `standbyAccountPresent` from local listaccts after SSH finalize restore. v184 disables pkgacct `--split` for direct SSH (panel chunks instead), assembles split cpmove parts when WHM left them behind, and validates gzip before send. v183 clears stale SSH chunk dirs on authorize, validates gzip magic on pkgacct/assembled tarballs, uses `ssh -T` for binary chunk sends, and fails restorepkg when WHM reports extract/restore errors (not only exit 0). v179 auto-detects **sshd listen port** on the standby for direct SSH replication and TCP-preflights before `pkgacct` on the source. v178 adds **direct SSH replication** (chunked source→standby transfer with API vault fallback). v176 reduces idle overhead by reusing its TLS connection and CA context, caching DNS, hostname and HAProxy discovery, and scheduling host/service/deep discovery at separate intervals. Heartbeats run no faster than every two seconds; failed API posts back off automatically while local jobs continue independently.

Agent 420 uses cPanel's current clustering marker when a local overwrite restore requires temporary DNS suppression. Its single-zone sync checks the SOA serial and expected address or alias records on outbound cluster peers and the nameservers advertised by the zone.

Agent 422 prepares the receiving cPanel zone and reports its serial and records for ServersCTL to plan. ServersCTL writes through the receiving server’s saved WHM API key. If that write fails, the agent can apply the same record edits through local WHM after validating zone ownership, the serial, and the original record values. It syncs the affected zone and verifies the authoritative answers.

Agent 423 can apply a reviewed AAAA removal when a cPanel DNS-only switch falls back to local WHM. It checks the zone serial and exact record value before removing the line.

Agent 429 limits each historical log upload to 1,000 records. The collector polls live sources between uploads, saves its journal cursor after each confirmed chunk, and resumes unfinished catch-up without skipping the saved snapshot window.
