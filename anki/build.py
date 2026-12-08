#!/usr/bin/env python3
"""
Build cm.apkg (an Anki deck) from notes.json — standard library only.

No third-party packages (no `genanki`): this emits a legacy Anki `.apkg`
(schema version 11) by hand — a zip of a SQLite `collection.anki2` plus a
`media` manifest — which current Anki still imports. Matching cm's own
stdlib-only ethos means anyone can regenerate the deck with just Python 3:

    python3 anki/build.py            # writes anki/cm.apkg from anki/notes.json

The build is deterministic (fixed timestamps, content-hashed note GUIDs), so
re-running it produces a byte-identical deck and GitHub diffs stay meaningful.
Re-importing an updated cm.apkg updates existing cards in place (Anki matches
notes by GUID), so learners keep their review history across deck updates.
"""

import base64
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))

# Deterministic identifiers / timestamps (seconds and ms). Fixed on purpose so
# the output is reproducible; the exact epoch is irrelevant to Anki.
CRT = 1_700_000_000            # collection creation (s)
TS = 1_700_000_000            # generic mod stamp (s)
TSMS = 1_700_000_000_000      # generic mod stamp (ms)
DECK_ID = 1_700_000_000_001
MID_BASIC = 1_700_000_000_002
MID_CLOZE = 1_700_000_000_003
NOTE_BASE = 1_700_000_100_000
CARD_BASE = 1_700_000_200_000
DECK_NAME = "cm — credential manager"

# One stylesheet for both note types. Readable in Anki's light and night modes;
# commands are monospace in a subtle box, and an "extra" block carries the
# worked example / the why.
CSS = """
.card {
  font-family: -apple-system, Segoe UI, Roboto, sans-serif;
  font-size: 19px; line-height: 1.5;
  color: #1a1a2e; background: #ffffff;
  max-width: 44em; margin: 0 auto; padding: 0 14px; text-align: left;
}
.front { font-weight: 600; }
hr#answer { border: 0; border-top: 2px solid #c9c9d6; margin: 14px 0; }
.back { }
code, kbd {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.92em;
  background: rgba(130,130,160,0.14); padding: 1px 5px; border-radius: 4px;
}
pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.88em; line-height: 1.45;
  background: rgba(130,130,160,0.12); border: 1px solid rgba(130,130,160,0.3);
  border-radius: 8px; padding: 10px 12px; overflow-x: auto; white-space: pre;
}
pre code { background: none; padding: 0; }
.extra {
  margin-top: 14px; padding: 10px 12px;
  background: rgba(90,150,255,0.10); border-left: 3px solid #5a96ff;
  border-radius: 6px; font-size: 0.93em;
}
.muted { opacity: 0.75; }
.cloze { font-weight: 700; color: #1268d6; }
.tag { font-size: 0.72em; letter-spacing: .04em; text-transform: uppercase;
       opacity: .55; }

.nightMode.card, .nightMode .card { color: #e6e6f0; background: #16161e; }
.nightMode code, .nightMode kbd, .nightMode pre { background: rgba(200,200,230,0.12); }
.nightMode pre { border-color: rgba(200,200,230,0.22); }
.nightMode hr#answer { border-top-color: #3a3a4a; }
.nightMode .extra { background: rgba(90,150,255,0.14); }
.nightMode .cloze { color: #6ab0ff; }
""".strip()

LATEX_PRE = (
    "\\documentclass[12pt]{article}\n\\special{papersize=3in,5in}\n"
    "\\usepackage[utf8]{inputenc}\n\\usepackage{amssymb,amsmath}\n"
    "\\pagestyle{empty}\n\\setlength{\\parindent}{0in}\n\\begin{document}\n")
LATEX_POST = "\\end{document}"

ANKI_SCHEMA = """
CREATE TABLE col (
  id integer primary key, crt integer not null, mod integer not null,
  scm integer not null, ver integer not null, dty integer not null,
  usn integer not null, ls integer not null, conf text not null,
  models text not null, decks text not null, dconf text not null, tags text not null);
CREATE TABLE notes (
  id integer primary key, guid text not null, mid integer not null,
  mod integer not null, usn integer not null, tags text not null,
  flds text not null, sfld integer not null, csum integer not null,
  flags integer not null, data text not null);
CREATE TABLE cards (
  id integer primary key, nid integer not null, did integer not null,
  ord integer not null, mod integer not null, usn integer not null,
  type integer not null, queue integer not null, due integer not null,
  ivl integer not null, factor integer not null, reps integer not null,
  lapses integer not null, left integer not null, odue integer not null,
  odid integer not null, flags integer not null, data text not null);
CREATE TABLE revlog (
  id integer primary key, cid integer not null, usn integer not null,
  ease integer not null, ivl integer not null, lastIvl integer not null,
  factor integer not null, time integer not null, type integer not null);
CREATE TABLE graves (usn integer not null, oid integer not null, type integer not null);
CREATE INDEX ix_notes_usn on notes (usn);
CREATE INDEX ix_cards_usn on cards (usn);
CREATE INDEX ix_revlog_usn on revlog (usn);
CREATE INDEX ix_cards_nid on cards (nid);
CREATE INDEX ix_cards_sched on cards (did, queue, due);
CREATE INDEX ix_revlog_cid on revlog (cid);
CREATE INDEX ix_notes_csum on notes (csum);
"""

_TAG_RE = re.compile(r"<[^>]+>")
_CLOZE_RE = re.compile(r"\{\{c(\d+)::")


def strip_html(s):
    return _TAG_RE.sub("", s).replace("&nbsp;", " ").strip()


def field_dict(name, ord_):
    return {"name": name, "ord": ord_, "sticky": False, "rtl": False,
            "font": "Arial", "size": 20, "media": []}


def models_json():
    basic = {
        "id": MID_BASIC, "name": "cm Basic", "type": 0, "mod": TS, "usn": -1,
        "sortf": 0, "did": DECK_ID,
        "tmpls": [{
            "name": "Card 1", "ord": 0,
            "qfmt": '<div class="front">{{Front}}</div>',
            "afmt": ('{{FrontSide}}<hr id="answer">'
                     '<div class="back">{{Back}}</div>'
                     '{{#Extra}}<div class="extra">{{Extra}}</div>{{/Extra}}'),
            "bqfmt": "", "bafmt": "", "did": None, "bfont": "", "bsize": 0,
        }],
        "flds": [field_dict("Front", 0), field_dict("Back", 1), field_dict("Extra", 2)],
        "css": CSS, "latexPre": LATEX_PRE, "latexPost": LATEX_POST,
        "req": [[0, "any", [0]]], "vers": [], "tags": [],
    }
    cloze = {
        "id": MID_CLOZE, "name": "cm Cloze", "type": 1, "mod": TS, "usn": -1,
        "sortf": 0, "did": DECK_ID,
        "tmpls": [{
            "name": "Cloze", "ord": 0,
            "qfmt": "{{cloze:Text}}",
            "afmt": ("{{cloze:Text}}"
                     '{{#Extra}}<div class="extra">{{Extra}}</div>{{/Extra}}'),
            "bqfmt": "", "bafmt": "", "did": None, "bfont": "", "bsize": 0,
        }],
        "flds": [field_dict("Text", 0), field_dict("Extra", 1)],
        "css": CSS, "latexPre": LATEX_PRE, "latexPost": LATEX_POST,
        "req": [[0, "any", [0]]], "vers": [], "tags": [],
    }
    return {str(MID_BASIC): basic, str(MID_CLOZE): cloze}


def decks_json():
    def deck(did, name, desc=""):
        return {"id": did, "name": name, "mod": TS, "usn": -1,
                "lrnToday": [0, 0], "revToday": [0, 0], "newToday": [0, 0],
                "timeToday": [0, 0], "collapsed": False, "browserCollapsed": False,
                "desc": desc, "dyn": 0, "conf": 1, "extendNew": 0, "extendRev": 0}
    return {
        "1": deck(1, "Default"),
        str(DECK_ID): deck(DECK_ID, DECK_NAME,
                           "Learn the cm credential manager. See the repo README for the "
                           "recommended Anki settings."),
    }


def dconf_json():
    return {"1": {
        "id": 1, "name": "Default", "replayq": True, "timer": 0, "maxTaken": 60,
        "usn": -1, "mod": 0, "autoplay": True,
        "lapse": {"leechFails": 8, "minInt": 1, "delays": [10], "leechAction": 1, "mult": 0},
        "rev": {"perDay": 200, "fuzz": 0.05, "ivlFct": 1, "maxIvl": 36500, "bury": False,
                "minSpace": 1, "ease4": 1.3, "hardFactor": 1.2},
        "new": {"perDay": 20, "delays": [1, 10], "separate": True, "ints": [1, 4, 7],
                "initialFactor": 2500, "bury": False, "order": 1},
    }}


def conf_json():
    return {"nextPos": 1, "estTimes": True, "activeDecks": [1], "sortType": "noteFld",
            "timeLim": 0, "sortBackwards": False, "addToCur": True, "curDeck": 1,
            "newBury": True, "newSpread": 0, "dueCounts": True,
            "curModel": str(MID_BASIC), "collapseTime": 1200}


def guid_for(seed):
    """Short, stable, URL-safe GUID from a seed string (Anki matches notes by it)."""
    h = hashlib.sha256(seed.encode("utf-8")).digest()[:8]
    return base64.b64encode(h).decode("ascii").rstrip("=")


def csum_for(first_field):
    return int(hashlib.sha1(strip_html(first_field).encode("utf-8")).hexdigest()[:8], 16)


def build(notes_path, out_path):
    with open(notes_path, encoding="utf-8") as fh:
        data = json.load(fh)
    notes = data["notes"]

    tmp = tempfile.mkdtemp(prefix="cm_anki_")
    db_path = os.path.join(tmp, "collection.anki2")
    con = sqlite3.connect(db_path)
    con.executescript(ANKI_SCHEMA)
    con.execute(
        "INSERT INTO col(id,crt,mod,scm,ver,dty,usn,ls,conf,models,decks,dconf,tags) "
        "VALUES(1,?,?,?,11,0,0,0,?,?,?,?,'{}')",
        (CRT, TSMS, TSMS, json.dumps(conf_json()), json.dumps(models_json()),
         json.dumps(decks_json()), json.dumps(dconf_json())))

    card_pos = 0
    counts = {"basic": 0, "cloze": 0, "cards": 0}
    for idx, n in enumerate(notes):
        ntype = n.get("type", "basic")
        nid = NOTE_BASE + idx
        tags = " " + " ".join(n.get("tags", [])) + " " if n.get("tags") else ""
        if ntype == "cloze":
            text, extra = n["text"], n.get("extra", "")
            flds = text + "\x1f" + extra
            sort = strip_html(text)
            con.execute(
                "INSERT INTO notes(id,guid,mid,mod,usn,tags,flds,sfld,csum,flags,data) "
                "VALUES(?,?,?,?,-1,?,?,?,?,0,'')",
                (nid, guid_for("cloze:%d:%s" % (idx, sort)), MID_CLOZE, TS, tags,
                 flds, sort, csum_for(text)))
            ords = sorted({int(m) - 1 for m in _CLOZE_RE.findall(text)}) or [0]
            counts["cloze"] += 1
        else:
            front, back, extra = n["front"], n.get("back", ""), n.get("extra", "")
            flds = front + "\x1f" + back + "\x1f" + extra
            sort = strip_html(front)
            con.execute(
                "INSERT INTO notes(id,guid,mid,mod,usn,tags,flds,sfld,csum,flags,data) "
                "VALUES(?,?,?,?,-1,?,?,?,?,0,'')",
                (nid, guid_for("basic:%d:%s" % (idx, sort)), MID_BASIC, TS, tags,
                 flds, sort, csum_for(front)))
            ords = [0]
            counts["basic"] += 1
        for ordn in ords:
            con.execute(
                "INSERT INTO cards(id,nid,did,ord,mod,usn,type,queue,due,ivl,factor,"
                "reps,lapses,left,odue,odid,flags,data) "
                "VALUES(?,?,?,?,?,-1,0,0,?,0,0,0,0,0,0,0,0,'')",
                (CARD_BASE + card_pos, nid, DECK_ID, ordn, TS, card_pos))
            card_pos += 1
            counts["cards"] += 1

    con.commit()
    con.close()

    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(db_path, "collection.anki2")
        z.writestr("media", "{}")

    return counts


if __name__ == "__main__":
    out = os.path.join(HERE, "cm.apkg")
    c = build(os.path.join(HERE, "notes.json"), out)
    print("wrote %s" % out)
    print("  notes: %d basic + %d cloze = %d; cards: %d"
          % (c["basic"], c["cloze"], c["basic"] + c["cloze"], c["cards"]))
