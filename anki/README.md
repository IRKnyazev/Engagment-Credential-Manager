# cm Anki deck

A spaced-repetition deck for learning the **`cm`** credential manager — the data
model, the full command surface, the importers, the queries/exports, and the
end-to-end workflows. ~75 notes / ~80 cards.

```
anki/
├── cm.apkg      ← import this into Anki
├── notes.json   ← the deck's source of truth (edit here)
├── build.py     ← stdlib-only builder: notes.json → cm.apkg
└── README.md    ← you are here
```

## Install

1. Install [Anki](https://apps.ankiweb.net/) (desktop) — or AnkiDroid / AnkiMobile.
2. **File → Import…** and pick `anki/cm.apkg` (or just double-click the file).
   It creates a deck called **`cm — credential manager`** and two note types
   (`cm Basic`, `cm Cloze`). Styling is built in and works in light and night mode.

Updating later: re-import a newer `cm.apkg` and Anki **updates cards in place**
(notes are matched by a stable GUID), so your review history is preserved.

## Recommended Anki configuration

This is a small "learn it, then retain it" deck, so the goal is to get through
the new cards quickly and then let scheduling keep them. Open the deck's gear →
**Options** and set:

**Scheduling — use FSRS (Anki ≥ 23.10).**
- Turn on **FSRS** (Options → *Advanced* / the FSRS section). It schedules far
  better than the legacy SM-2 algorithm.
- **Desired retention: `0.90`** (a good default; raise toward 0.92 if these
  commands are load-bearing for you, lower to ~0.88 if reviews pile up).
- Leave the default parameters; after ~a few weeks of reviews you can click
  **Optimize** to fit them to your own history.
- On older Anki without FSRS, the defaults are fine — just apply the limits below.

**Daily limits.**
- **New cards/day: `20`** to pace it over ~4 days, or bump to `30–40` to finish
  in 2–3 days. It's only ~80 cards.
- **Maximum reviews/day: `9999`** (effectively uncapped). On a deck this small you
  never want reviews deferred.

**Display order (so cards arrive in teaching order, not shuffled).**
- **New card gather order: `Deck`**
- **New card sort order: `Order gathered`**

  The deck is authored in a deliberate sequence (model → grammar → macros →
  flat/aliases → atomic → importers → queries → exports → concepts → workflows),
  and `build.py` preserves that order. These two settings make Anki present it
  that way instead of randomising.

**Siblings.**
- A couple of cloze notes produce 2 cards (e.g. `-m 1000` and `-m 5600` from one
  card). Enable **Bury new siblings** and **Bury review siblings** so you don't
  see both halves of a note on the same day.

**Learning steps.** The default `1m 10m` is fine. If you want early cards to
stick harder, use `1m 10m 1h`.

Everything else (leech threshold 8, 60s max answer time) can stay default.

## How the deck is organised

Every note is tagged with a category — browse or filter with `tag:<name>`:

| tag | covers |
|---|---|
| `model` | the mental model: identities vs secrets, dedup, cracked≠verified |
| `grammar` | identity grammar (`DOMAIN\user`, `user@host`, `--null`, realms) |
| `flat` | the flat `cred` syntax (`user: pass: nt: realm:`) and its one rule |
| `aliases` | one box = one host (IP + DNS/NetBIOS), auto-unify |
| `macros` | `cred` / `works` / `fail` / `cracked` / `reset` |
| `atomic` | `add` / `link` / `access` / `supersede` / `observe` / `unlock` / `merge` |
| `secrets` | secret types, blobs, and the hashcat/John crack hints |
| `importers` | `passwd` `shadow` `ldapdomaindump` `pwdump` `nxc` `kerberoast` `asrep` |
| `queries` | `ls` / `where` / `users` / `hashes` / `todo-crack` / `show` / `stats` |
| `exports` | `export users/passwords/pairs/hashes/key` and what each excludes |
| `concepts` | superseded, origin discovered/introduced, provenance, loose secrets |
| `config` | `CM_DB`, `-q`, `NO_COLOR`, `CM_DEBUG`, help |
| `workflow` | offline-crack round-trip, online spray, PtH, admin/lateral view |

A good first pass: study `model`, `grammar` and `macros` first (the gather order
already front-loads them), then let the rest flow in.

## Regenerating / contributing

`notes.json` is the source; `cm.apkg` is generated. To change a card, edit
`notes.json` and rebuild — **no dependencies, just Python 3**:

```bash
python3 anki/build.py        # writes anki/cm.apkg
```

The build is deterministic (fixed timestamps, content-hashed GUIDs), so a rebuild
with no content change produces the same file and diffs stay meaningful. Keep the
deck in step with `cm` when commands change.

> Note type: `cm Basic` has fields **Front / Back / Extra** (Extra holds the
> worked example or the *why*); `cm Cloze` has **Text / Extra**. Fields may
> contain HTML (`<code>`, `<pre>`).
