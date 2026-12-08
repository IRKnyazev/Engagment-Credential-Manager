# cm — Design Report

> Factual reference for a from-scratch rebuild. Describes `cm` **as it exists
> today** (VERSION `1.0.0`, `cm` = 2488 LOC, single file, Python-3 stdlib only).
> Nothing here proposes changes.

---

## 1. Purpose

`cm` is a single-file CLI that tracks the **usernames, passwords, hashes, keys and
tickets** collected during one penetration-test / CTF engagement, and **what has
been done with them** — which credential was found where, which logs in where, and
where it grants admin. It is the engagement's **source of truth for credential
state and lateral-movement reach**: one SQLite database per engagement boundary (a
standalone box, or an AD forest), queried at a glance and fed straight back into
offline crackers (hashcat/John) and online tools (NetExec/hydra). It is a *ledger*,
not an exploitation framework: it records and answers questions, it does not attack.

---

## 2. Schema

Full DDL, verbatim (the module-level `SCHEMA` string, run via
`executescript` on every startup so it is create-only and self-migrating):

```sql
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS domains (
    id    INTEGER PRIMARY KEY,
    fqdn  TEXT NOT NULL UNIQUE COLLATE NOCASE,
    notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS hosts (
    id    INTEGER PRIMARY KEY,
    name  TEXT NOT NULL UNIQUE COLLATE NOCASE,
    os    TEXT,
    notes TEXT NOT NULL DEFAULT ''
);

-- alternate names for a host (an IP, a DNS name, a NetBIOS name). Any reference
-- to one of these resolves to the host whose `name` is canonical, so the same
-- box referenced by IP and by hostname is ONE host, not two.
CREATE TABLE IF NOT EXISTS host_aliases (
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    alias   TEXT NOT NULL UNIQUE COLLATE NOCASE
);

CREATE TABLE IF NOT EXISTS services (
    id      INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port    INTEGER NOT NULL,
    service TEXT NOT NULL DEFAULT '',
    notes   TEXT NOT NULL DEFAULT '',
    UNIQUE(host_id, port, service)
);

CREATE TABLE IF NOT EXISTS identities (
    id          INTEGER PRIMARY KEY,
    username    TEXT NOT NULL,
    realm_type  TEXT NOT NULL CHECK(realm_type IN ('domain','host','service','unknown')),
    realm_id    INTEGER NOT NULL DEFAULT 0,
    uid         INTEGER,
    shell       TEXT,
    description TEXT NOT NULL DEFAULT '',
    notes       TEXT NOT NULL DEFAULT '',
    UNIQUE(username, realm_type, realm_id)
);

CREATE TABLE IF NOT EXISTS secrets (
    id         INTEGER PRIMARY KEY,
    type       TEXT NOT NULL CHECK(type IN (
        'plaintext','ntlm','lm','netntlmv1','netntlmv2','kerberos_tgs',
        'kerberos_asrep','dcc2','sha512crypt','sha256crypt','md5crypt',
        'bcrypt','yescrypt','ssh_private_key','certificate_pfx',
        'kerberos_ticket','other')),
    value      TEXT NOT NULL,
    label      TEXT NOT NULL DEFAULT '',
    filename   TEXT,
    expires_at TEXT,
    notes      TEXT NOT NULL DEFAULT '',
    UNIQUE(type, value)
);

CREATE TABLE IF NOT EXISTS identity_secrets (
    id          INTEGER PRIMARY KEY,
    identity_id INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    secret_id   INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    origin      TEXT NOT NULL DEFAULT 'discovered' CHECK(origin IN ('discovered','introduced')),
    superseded  INTEGER NOT NULL DEFAULT 0 CHECK(superseded IN (0,1)),
    notes       TEXT NOT NULL DEFAULT '',
    UNIQUE(identity_id, secret_id)
);

CREATE TABLE IF NOT EXISTS secret_links (
    id             INTEGER PRIMARY KEY,
    from_secret_id INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    to_secret_id   INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    relation       TEXT NOT NULL CHECK(relation IN ('cracks','unlocks')),
    UNIQUE(from_secret_id, to_secret_id, relation)
);

CREATE TABLE IF NOT EXISTS accesses (
    id          INTEGER PRIMARY KEY,
    identity_id INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    secret_id   INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    host_id     INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
    service_id  INTEGER REFERENCES services(id) ON DELETE CASCADE,
    scope       TEXT NOT NULL CHECK(scope IN ('host','service')),
    protocol    TEXT NOT NULL DEFAULT '',
    privilege   TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'untested' CHECK(status IN ('valid','invalid','untested','expired')),
    notes       TEXT NOT NULL DEFAULT '',
    CHECK ((scope='host'    AND host_id    IS NOT NULL AND service_id IS NULL) OR
           (scope='service' AND service_id IS NOT NULL AND host_id    IS NULL)),
    UNIQUE(identity_id, secret_id, host_id, service_id, protocol)
);

CREATE TABLE IF NOT EXISTS observations (
    id          INTEGER PRIMARY KEY,
    found_at    TEXT NOT NULL,
    method      TEXT NOT NULL DEFAULT '',
    host_id     INTEGER REFERENCES hosts(id) ON DELETE SET NULL,
    identity_id INTEGER REFERENCES identities(id) ON DELETE CASCADE,
    secret_id   INTEGER REFERENCES secrets(id) ON DELETE CASCADE,
    notes       TEXT NOT NULL DEFAULT '',
    CHECK (identity_id IS NOT NULL OR secret_id IS NOT NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_obs
    ON observations(method, IFNULL(host_id,0), IFNULL(identity_id,0), IFNULL(secret_id,0));
```

### Table-by-table

| Table | PK | What it is / source of truth | Key constraints |
|---|---|---|---|
| **domains** | `id` | A domain/realm by FQDN. Source of truth for domains. | `fqdn` UNIQUE NOCASE |
| **hosts** | `id` | A machine. Its `name` is the **canonical** label. Source of truth for hosts. | `name` UNIQUE NOCASE |
| **host_aliases** | (no PK) | Alternate names for a host (IP, DNS, NetBIOS). Makes IP-vs-name references resolve to one host. | `alias` UNIQUE NOCASE; `host_id` FK→hosts (CASCADE) |
| **services** | `id` | A listening service = host + port (+ optional name). | `host_id` FK→hosts; `UNIQUE(host_id,port,service)` |
| **identities** | `id` | A **principal** (a username) *within a realm*. Source of truth for WHO. | `UNIQUE(username,realm_type,realm_id)`; `realm_type` CHECK |
| **secrets** | `id` | A **credential material** value (password / hash / key-blob / ticket). Source of truth for WHAT — one value exists **once**. | `UNIQUE(type,value)`; `type` CHECK (17 types) |
| **identity_secrets** | `id` | **Ownership** edge: this identity has/uses this secret. Source of truth for who-owns-what. | `UNIQUE(identity_id,secret_id)`; `origin` + `superseded` CHECKs |
| **secret_links** | `id` | **Derivation** edge between two secrets: `cracks` (hash→plaintext) or `unlocks` (passphrase→key). | `UNIQUE(from,to,relation)` |
| **accesses** | `id` | A **proven login outcome**: (identity+secret) against a host or service, with `status` + `privilege`. Source of truth for lateral reach. | polymorphic-target CHECK; `UNIQUE(identity,secret,host,service,protocol)` |
| **observations** | `id` | **Provenance**: where/how/when something was seen (append-only log). Source of truth for sourcing. | `ux_obs` UNIQUE INDEX; at-least-one-of CHECK |

### Relationships (text ER sketch)

```
domains ─┐
hosts ───┼─(realm_type + realm_id)─>  identities ──< identity_secrets >── secrets
services─┘        (polymorphic,            │                               │  ^
hosts ──< host_aliases                     │                               │  │ secret_links
hosts ──< services                         │                               │  └─(cracks/unlocks)
                                           │                               │
                        accesses >─────────┴──────────────────────────────┘
                        accesses ── host_id ─> hosts   /  service_id ─> services
                        observations ── identity_id / secret_id / host_id (provenance)
```

**The one deliberate non-FK:** `identities.realm_id` is a **polymorphic pointer** —
it references `domains.id`, `hosts.id`, or `services.id` depending on `realm_type`
(or `0` when `unknown`). There is no SQL foreign key on it; integrity is enforced
in code (`resolve_place`). This is the single biggest schema trade-off (see §8).
Everything else is a real FK with `ON DELETE CASCADE` (except `observations.host_id`,
which is `SET NULL`).

Three "entity" tables (`domains`/`hosts`/`services`) are **places**; `identities`
and `secrets` are the two nouns; `identity_secrets`, `secret_links`, `accesses`
and `observations` are the four edge/event tables that connect them.

---

## 3. Subcommands

Global options (must precede the subcommand): `--db PATH` (else `$CM_DB`, else
`./engagement.db`), `-q/--quiet` (suppress teaching echoes), `--version`.
Running `cm`, `cm import`, or `cm add` with no subcommand prints that group's help.

Two tiers: **macros** (`cred/works/fail/reset/cracked`) auto-create every place /
identity / secret they touch and echo the atomic steps; **atomic** commands
(`add/link/access/supersede/observe/unlock/merge`) do one thing.

| Command | Purpose | Key args / flags | Example | Prints |
|---|---|---|---|---|
| `init` | create/ensure the db | `[path]` | `cm init` | `initialised new engagement db: …` |
| `cred` | record a credential (identity+secret+link, optional target) | `tokens…` (flat `user: pass: nt: realm:…` **or** one `IDENT`); secret flags `--pass/--nt/--hash/--key/--pfx/--ticket/--expires/--label`; `--realm/--null`; target `--at/--proto/--priv/--scope`; `--status/--origin/--src/--desc/--uid/--shell` | `cm cred 'CORP\jsmith' --nt 00…  --src responder` | `+ user / + secret / + link / + observation` echoes |
| `works` | confirm a working login → `status=valid` | `identity`; `--secret`; secret flags; target flags; `--src` | `cm works 'CORP\jsmith' --at HOST1 --proto smb` | `+ access … [valid]` |
| `fail` | record a failed login → `status=invalid` (no ownership link) | same as `works` | `cm fail svc@H --at H --proto smb` | `+ access … [invalid]` |
| `reset` | you changed a target's password: supersede old + add yours as `introduced` | `identity`; secret flags; `--src` | `cm reset 'CORP\v' --pass New1` | supersede + link echoes |
| `cracked` | a hash resolved to a plaintext (single or bulk) | `[ref]`; `--pass/--plaintext`; `--from FILE`; `--stdin` | `cm cracked --from hashcat.potfile` | `cracked: … N new, M already linked` |
| `unlock` | link a passphrase to a key/pfx (`unlocks`) | `--key/--pfx/--secret`; `--passphrase`; `--with` | `cm unlock --pfx '#7' --passphrase x` | `+ unlocks …` |
| `merge` | fold one identity into another (realm mistake fix) | `source dest` | `cm merge 'WK\sam' sam@10.0.0.5` | `- merged … (N secrets, …)` |
| `supersede` | mark an identity's secret stale | `identity`; `--secret` | `cm supersede 'CORP\u' --secret '#3'` | `- supersede …` |
| `add host` | a host, optionally with alias names | `name`; `--os`; `--alias` (repeatable) | `cm add host dc01 --alias 10.0.0.10` | `+ host / + host-alias` |
| `add domain` | a domain | `fqdn` | `cm add domain corp.local` | `+ domain` |
| `add service` | a service | `--host --port [--name]` | `cm add service --host H --port 1433` | `+ service` |
| `add user` | an identity with no secret yet | `identity`; `--realm/--null`; `--desc/--uid/--shell` | `cm add user 'CORP\bob'` | `+ user` |
| `add secret` | an ownerless ("loose") secret | secret flags; `--src` | `cm add secret --pass 'Welcome1'` | `+ secret / + observation` |
| `link` | link an existing secret to an identity | `identity`; `--secret` (req); `--origin` | `cm link 'CORP\u' --secret '#1'` | `+ link` |
| `access` | record an access row directly | `identity`; secret flags/`--secret`; target flags; `--status` | `cm access u@H --secret '#1' --at H` | `+ access` |
| `observe` | add a provenance observation | `--user/--null/--realm`; `--secret`; `--method`; `--host` | `cm observe --user u@H --method share` | `+ observation` |
| `import …` | bulk import (see §4) | `passwd/shadow/ldapdomaindump/pwdump(≡samdump,secretsdump)/nxc/kerberoast/asrep(≡asreproast)`; `--host/--domain`; `file` | `cm import nxc out.txt` | `imported: N …` (or format card if no file) |
| `users` | list identities | `--domain/--host/--realm` | `cm users --domain corp.local` | one label per line |
| `hashes` | list stored hashes (crack hints→stderr) | `--type` | `cm hashes --type ntlm` | `#id<TAB>type<TAB>value` + stderr hint |
| `todo-crack` | crackable, not-yet-cracked, still-live hashes | — | `cm todo-crack` | `#id type value` + crack-command hint |
| `where` | where a cred works / who works on a host / all | `--user/--null/--realm`; `--host`; `--valid`; `--admin` (only elevated valid logins — where you have admin) | `cm where --admin` | grouped access list, colour-coded |
| `show` | a user or secret in detail | `kind {user,secret}` `name`; `--realm/--null` | `cm show user 'CORP\jsmith'` | secrets, accesses, provenance |
| `ls` | whole-engagement overview | `--host/--domain/--valid` | `cm ls` | places, identities, loose secrets, to-crack count |
| `stats` | summary counts | — | `cm stats` | per-table + per-type/status counts |
| `export` | emit data for other tools | `what {users,passwords,pairs,hashes,key}` `[ref]`; `--type/--domain/--host/--introduced/--all` | `cm export pairs --type ntlm` | newline list to stdout (hints→stderr) |

---

## 4. Importers / parsers

Seven ingesters under `cm import`. Running any with **no file** prints a format
card instead of parsing (self-documenting). A shared `_read_lines()` reads a file
or stdin and `splitlines()`. All are line-oriented and tolerant: unrecognised
lines are skipped, so a whole tool log can be piped in.

| Format | Parse method | Fields extracted | Quirks |
|---|---|---|---|
| **passwd** (`/etc/passwd`) | `line.split(":")` | `name`=field 0, `uid`=2, `gecos`=4, `shell`=**field −1** | Shell anchored from the **right** so a stray colon in GECOS can't shift it; rows whose shell ∈ `NOLOGIN_SHELLS` are dropped (only login users). Filed under `--host`. |
| **shadow** (`/etc/shadow`) | `line.split(":")`, hash field must start with `$` | `$id$…` → crypt type via `SHADOW_PREFIXES` (`$6$`→sha512crypt, `$y$`→yescrypt, …) | `*`/`!`/empty = no password → skipped. Attaches the hash to the matching host user. |
| **ldapdomaindump** (`domain_users.json`) | `json.load` (stdlib `json`) | iterates entries; `sAMAccountName`, description | JSON, not line-based. Creates **identities only** (no secrets) under `--domain`. Bad JSON → clean error. |
| **pwdump / NTDS** (aliases `samdump`, `secretsdump`) | `line.split(":")`, keep rows with a 32-hex NT field | `name:rid:lm:nt:::` → username (strips `DOMAIN\` prefix via `split("\\")[-1]`), NT hash | `--host` ⇒ local accounts (SAM); `--domain` ⇒ domain accounts (NTDS). NT lowercased on store. |
| **nxc** (NetExec/CME console) | whitespace `split`, locate the `[+]` token index | cols `PROTO IP PORT HOSTNAME`; cred after `[+]`; `(Pwn3d!)` flag | **Registers the HOSTNAME as an alias of the IP** (unify, §8). Local-vs-domain decided by `DOMAIN == HOSTNAME`. Secret that is 32-hex (or `lm:nt`) → `ntlm`, else `plaintext`. Uses the real port column, not the proto default. `Pwn3d!` → admin + `valid`. |
| **kerberoast** (impacket GetUserSPNs) | **regex** `^\$krb5tgs\$(?:\d+\$)?\*([^$]+)\$([^$]+)\$` per line | `user` + `REALM` pulled from the hash string; whole line stored verbatim as a `kerberos_tgs` secret | Realm comes from the hash itself (or `--domain` overrides). Filed as a **domain** account. Line stored verbatim so a later `cracked --from <potfile>` matches. First regex-based importer. |
| **asrep** (impacket GetNPUsers; alias `asreproast`) | **regex** `^\$krb5asrep\$(?:\d+\$)?([^@]+)@([^:]+):` per line | `user` + `REALM` from the hash; stored verbatim as `kerberos_asrep` | Same shape as kerberoast; non-matching lines (log noise, other hash types) skipped. |

**Potfile re-import** (`cracked --from` / `--stdin`, not under `import`): for each
stored non-plaintext, non-blob hash it precomputes the lowercased `value + ":"`
prefix once; each potfile line is lowercased and tested with `startswith(prefix)`.
On a hit the plaintext is sliced from the **raw** line (so the password keeps its
case while the hash matches case-insensitively). Idempotent, and it prints any
cracked hash it could not find in the db.

---

## 5. Signature queries

The questions `cm` exists to answer, with the actual SQL.

**"Where does this credential log in?"** (`cm where --user`)
```sql
SELECT * FROM accesses WHERE identity_id=? ORDER BY status, scope;
```
Every recorded login outcome for one identity — valid, invalid, untested.

**"Who works on this host, and where are they admin?"** (`cm where --host`)
```sql
SELECT a.* FROM accesses a LEFT JOIN services s ON s.id=a.service_id
WHERE a.host_id=? OR s.host_id=? ORDER BY a.status;
```
All accesses landing on a host — directly (host scope) **or** via one of its
services — with each row's `privilege` showing admin/local_admin/etc.

**"Every confirmed foothold"** (`cm where --valid`, the lateral-movement view)
```sql
SELECT * FROM accesses WHERE status='valid' ORDER BY status, scope;
```

**"Where do I have admin?"** (`cm where --admin`)
```sql
SELECT * FROM accesses
WHERE status='valid' AND privilege IN ('local_admin','domain_admin','root')
ORDER BY status, scope;
```
Confirmed logins whose `privilege` is elevated (`ELEVATED_PRIVS`) — admin implies
valid. The `IN (…)` is built with one `?` per elevated level, values passed as
params.

**"What's left to crack?"** (`cm todo-crack`)
```sql
SELECT s.* FROM secrets s
WHERE s.type IN (<crackable types>)
  AND NOT EXISTS (SELECT 1 FROM secret_links sl
                  WHERE sl.to_secret_id=s.id AND sl.relation='cracks')
  AND ( (SELECT COUNT(*) FROM identity_secrets il WHERE il.secret_id=s.id)=0
        OR EXISTS (SELECT 1 FROM identity_secrets il
                   WHERE il.secret_id=s.id AND il.superseded=0) )
ORDER BY s.type, s.id;
```
Crackable hashes that are **not already cracked** (no inbound `cracks` link) and
still **live** (ownerless, or owned by at least one non-superseded link).

**"A reuse wordlist of passwords actually found"** (`cm export passwords`)
```sql
SELECT DISTINCT s.value FROM secrets s WHERE s.type='plaintext' AND (
    EXISTS (SELECT 1 FROM identity_secrets il WHERE il.secret_id=s.id AND il.origin='discovered')
 OR EXISTS (SELECT 1 FROM secret_links sl WHERE sl.from_secret_id=s.id AND sl.relation='cracks'));
```
Only plaintexts owned (discovered, not tester-planted) or obtained by cracking —
excludes planted creds, failed-guess orphans and key passphrases.

**"Spray / pass-the-hash pairs"** (`cm export pairs --type ntlm`)
```sql
SELECT i.username AS u, s.value AS v
FROM identity_secrets il JOIN identities i ON i.id=il.identity_id
JOIN secrets s ON s.id=il.secret_id
WHERE s.type=? AND il.superseded=0;      -- +AND il.origin='introduced' with --introduced
```
`user:value` pairs of a given type; superseded links excluded so dead passwords
aren't re-sprayed. `--introduced` flips it to the "credentials I planted" (revert
list).

---

## 6. Correctness properties

- **Idempotency via UNIQUE + upsert.** Every table that can be re-inserted has a
  natural-key UNIQUE constraint (`secrets(type,value)`, `identities(username,
  realm_type,realm_id)`, `services(host_id,port,service)`, `identity_secrets
  (identity_id,secret_id)`, `accesses(identity,secret,host,service,protocol)`,
  `host_aliases(alias)`, `domains(fqdn)`, `hosts(name)`). All writes go through
  `upsert_*` helpers that `SELECT`-then-`INSERT`, so re-running an import never
  duplicates. Observations can't use a plain UNIQUE (their nullable columns would
  each read as distinct), so they use a **unique index on `IFNULL(col,0)`**
  (`ux_obs`) to dedupe identical provenance lines including NULLs.
- **Dedup as a design primitive.** `secrets` unique by `(type,value)` is the spine:
  the same hash found on ten hosts is **one** row with ten ownership edges, so
  cracking it once propagates everywhere. The `cracked`/`merge`/`absorb` paths lean
  on this.
- **SQL-injection safety.** Every query uses `?` placeholders; values are never
  string-formatted in. The only interpolation is structural — building the right
  number of placeholders for an `IN (…)` with `",".join("?" * len(...))` and
  passing the values as params — and identifiers that come from a fixed in-code
  list, never user input.
- **Transactions / atomicity of output.** `PRAGMA foreign_keys = ON` is set on
  every connection. Teaching echoes are **buffered** (`Store._buf`) and flushed
  **only after** `conn.commit()` succeeds, so a failed op prints nothing — the
  console never claims a write the db didn't keep. Multi-row operations (`merge`,
  host `absorb`) repoint rows and catch `sqlite3.IntegrityError` per-row to drop
  the duplicate (same pattern reused by `_fold_identity`/`_absorb_service`/
  `_absorb_host`). `main()` wraps the dispatch so any `CmError`/`sqlite3.Error`/
  value error becomes a clean `error: …` line (exit 1), not a traceback; `CM_DEBUG=1`
  re-raises.

---

## 7. Dependencies & shape

- **Language / deps:** Python 3, **stdlib only** — `argparse`, `base64`, `os`,
  `re`, `sqlite3`, `sys`, `datetime`. No third-party packages, no `pip install`;
  runs on a stock Kali box. (`re` is used only by the roast importers; `json` is
  imported locally inside the one JSON path, `import ldapdomaindump`.)
- **Shape:** **one executable file**, `cm` (2488 LOC), not a package. Internally it
  is ordered as: module docstring → vocab constants (`SECRET_TYPES`, `FLAT_KEYS`,
  `PROTO_DEFAULTS`, …) → `SCHEMA` string → parsing helpers (`parse_principal`,
  `split_host_port`, …) → a `Store` class (the db + all `upsert_*`/resolve/fold
  helpers, each echoing what it did) → `cmd_*` functions (one per subcommand) →
  `build_parser()` → `main()`.
- **Repo layout:** `cm` (the tool), `README.md`, `tests/test_scenarios.py` (790
  LOC, dependency-free scenario runner — 39 end-to-end scenarios against a real
  temp db, no pytest required), `examples/` (one sample per import format),
  `labs/` (GOAD/HackSmarter walkthroughs). No build system; the file *is* the
  artifact (`chmod +x cm`).

---

## 8. Design decisions & lessons

**The three decisions that shape everything:**

1. **Secrets are global and unique by `(type,value)`; ownership is a separate
   edge.** A credential value exists once; who holds it is the `identity_secrets`
   join (with `origin` discovered/introduced and a per-link `superseded` flag).
   This is what makes "crack once, propagates to every owner" and "supersede one
   owner's rotated password without touching the shared hash" fall out naturally.
   *Rejected:* storing a password as a column on the user row (the obvious first
   design) — it can't express a shared hash or a cracked-once relationship.

2. **Cracking ≠ logging in.** Three distinct relationships are kept apart:
   ownership (`identity_secrets`), secret→secret derivation (`secret_links`:
   `cracks`/`unlocks`), and proven login outcome (`accesses.status`). A cracked
   hash links a plaintext but creates **no** access; `valid` only ever comes from
   `works`. This mirrors how an operator actually reasons and keeps "I have the
   password" separate from "it logs in here."

3. **Single file, stdlib only, two command tiers + teaching echoes.** It must
   `scp` onto any box and run. The everyday macros (`cred/works/fail/cracked`)
   auto-create everything and print the atomic steps they ran, so the model is
   learnable without reading the schema; the atomic commands exist underneath for
   surgical edits. *Rejected:* a Postgres/msfdb-style service (too heavy for a
   field tool).

**Hard to get right / rough edges (what a rebuild should watch):**

- **The polymorphic `realm_type`/`realm_id` pair has no FK.** It's the cleanest way
  to say "an identity lives in a domain *or* a host *or* a service," but it trades
  away referential integrity (code in `resolve_place` must uphold it) and makes the
  `identities→place` join un-expressible in plain SQL. A rebuild could instead use
  three nullable FK columns (`domain_id`/`host_id`/`service_id`) with a CHECK that
  exactly one is set — more columns, but real FKs and simpler joins.
- **Host identity vs host *name* was a late, significant addition.** Originally one
  box referenced by IP and by hostname became two hosts, and host-local identities
  split; the fix was `host_aliases` + alias-aware resolution + auto-registering the
  pairing from nxc output. A rebuild should model a host as *(canonical + aliases)*
  from day one. The canonical name is still **insertion-order dependent** (first
  spelling seen wins; nxc makes the IP canonical) — a known cosmetic rough edge.
- **`merge` covers the realm mistake aliases don't.** Aliases unify two *names for
  one box*; `merge` folds one *identity* into another when the same account was
  filed under two realms (e.g. `COMPUTER\user` read as a domain vs the local
  `user@host`). Two different problems, two different tools — easy to conflate.
- **No `delete`/`rm`.** You can add, supersede, merge and absorb, but not remove a
  row; cleaning up a typo'd entry needs `merge` or raw SQL. The most-requested gap.
- **CLI ergonomics footguns:** global flags (`--db`, `-q`) must precede the
  subcommand (argparse); and flat `user:`/`pass:` syntax is a `cred`-only
  convenience — `parse_principal` deliberately rejects it elsewhere so
  `add user user:bob` can't bake `user:` into a username.

**If starting over:** keep decisions 1–3 unchanged (they are the heart of the
tool). Change: model the identity→place link with real FK columns + a one-of CHECK;
make a host *(canonical name + alias set)* native, with a deterministic
"prefer-a-hostname-over-an-IP" canonical rule; and add a filtered `delete` from the
start.
