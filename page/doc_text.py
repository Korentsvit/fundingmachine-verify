"""The words of a document the reader received, for the comparison on the certificate page (docs/HOSTED_PAGE.md, section
13). Runs in the reader's browser under Pyodide, on the standard library alone.

An applicant gains from the answer "the same words", so a Word file may be made to hold one text for this reader and show
another in Word. Names are therefore matched with their namespace, a file that could be opened in two ways is refused, and
wherever what Word shows cannot be told from the file, that is a doubt: the page then never says that the words are the
same. ECMA-376 is the format's rule."""

import io
import json
import re
import zipfile
from xml.etree import ElementTree

MOST = 64 * 1024 * 1024
PASTE = "Open it, select all of its text, copy it, and paste it into the box."


class CannotRead(Exception):
    pass


def _part(z: zipfile.ZipFile, name: str) -> bytes:
    try:
        with z.open(name) as f:
            data = f.read(MOST + 1)
    except KeyError:
        raise CannotRead("The file has no text part a Word file must have. " + PASTE) from None
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, OSError, ValueError) as e:
        raise CannotRead("The file is damaged or locked with a password. " + PASTE) from e
    except Exception as e:  # zlib.error, without importing zlib for its name
        raise CannotRead("The file is damaged. " + PASTE) from e
    if len(data) > MOST:
        raise CannotRead("The text inside the file is over 64 MiB, the most this page reads.")
    return data


def _tree(data: bytes) -> ElementTree.Element:
    # Word writes UTF-8 and no document type. A type could only define entities that grow without end; a zero byte at the
    # start is UTF-16 or UTF-32, in which the search for one would find nothing.
    declared = re.match(rb"""(?:\xef\xbb\xbf)?<\?xml[^>]*?encoding\s*=\s*["']([^"']*)""", data)
    if (b"\0" in data[:8] or data[:2] in (b"\xff\xfe", b"\xfe\xff") or b"<!DOCTYPE" in data or b"<!ENTITY" in data
            or (declared and declared[1].lower() not in (b"utf-8", b"us-ascii"))):
        raise CannotRead(ODD)
    try:
        return ElementTree.fromstring(data)
    except (ElementTree.ParseError, ValueError, LookupError) as e:
        raise CannotRead("The text inside the file is damaged. " + PASTE) from e


ODD = "The file is not written the way Word writes one. " + PASTE
# The two forms of the format, each with its own names for text, formulas and the links between parts. A file uses one.
FORMS = {
    "http://schemas.openxmlformats.org/wordprocessingml/2006/main": "http://schemas.openxmlformats.org/officeDocument/2006/math",
    "http://purl.oclc.org/ooxml/wordprocessingml/main": "http://purl.oclc.org/ooxml/officeDocument/math",
}
LINKS = ("http://schemas.openxmlformats.org/officeDocument/2006/relationships/", "http://purl.oclc.org/ooxml/officeDocument/relationships/")
MC = "http://schemas.openxmlformats.org/markup-compatibility/2006"
RELATIONSHIP = "{http://schemas.openxmlformats.org/package/2006/relationships}Relationship"
# What Word itself puts around the text of a drawing or a text box.
DRAWN = re.compile(r"http://schemas\.openxmlformats\.org/drawingml/|http://purl\.oclc\.org/ooxml/drawingml/|urn:schemas-microsoft-com:(vml|office:)"
                   r"|http://schemas\.microsoft\.com/office/(word|drawing)/")
RIGHT_TO_LEFT = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")


def _split(e: ElementTree.Element) -> tuple[str, str]:
    space, brace, name = e.tag.rpartition("}")
    return (space[1:], name) if brace else ("", name)


class _Story:
    """One Word file's text, and what was seen on the way: ``notes`` to say, ``doubts`` that rule out "the same"."""

    def __init__(self, w: str, hiding: set[str], hides_all: bool):
        self.w, self.m = w, FORMS[w]
        self.hiding, self.hides_all = hiding, hides_all
        self.saw: set[str] = set()
        self.fields: list[str] = []  # each open field: in its "code", which Word does not show, or its "result"
        self.notes: dict[str, list[str]] = {"footnoteReference": [], "endnoteReference": []}

    def on(self, e: ElementTree.Element) -> bool:
        return e.get(f"{{{self.w}}}val") not in ("0", "false", "off")

    def properties(self, e: ElementTree.Element) -> list[tuple[str, ElementTree.Element]]:
        """Every setting under a run's or a paragraph's properties, but for what a tracked change says it was before."""
        out, stack = [], list(e)
        while stack:
            x = stack.pop()
            space, name = _split(x)
            if name.endswith("Change"):
                continue
            if space == self.w:
                out.append((name, x))
            stack.extend(x)
        return out

    def settle(self, e: ElementTree.Element) -> None:
        for name, x in self.properties(e):
            if name in ("vanish", "hidden") and self.on(x):
                self.saw.add("hidden")
            elif name in ("pStyle", "rStyle", "tblStyle") and x.get(f"{{{self.w}}}val") in self.hiding:
                self.saw.add("hidden")
            elif name == "vertAlign" and x.get(f"{{{self.w}}}val") != "baseline":
                self.saw.add("raised")

    def text(self, root: ElementTree.Element, depth: int = 0) -> str:
        if depth > 20:
            raise CannotRead(ODD)
        out: list[str] = []
        # Walked with a stack of its own: a file can nest deeper than Python may recurse.
        stack: list[ElementTree.Element | str] = [root]
        while stack:
            e = stack.pop()
            if isinstance(e, str):
                out.append(e)
                continue
            space, kind = _split(e)
            if space == MC and kind == "AlternateContent":
                # Word shows the first Choice it understands, or else the Fallback. Which one is not for this page to say.
                read = [self.text(x, depth + 1) for x in e if _split(x) in ((MC, "Choice"), (MC, "Fallback"))]
                if len({" ".join(t.split()) for t in read}) > 1:
                    self.saw.add("either")
                if read:
                    if "\n" in read[0] and out and not out[-1].endswith("\n"):
                        out.append("\n")
                    out.append(read[0])
                continue
            if space == self.m:
                if kind == "t":
                    out.append("".join(e.itertext()))
                    continue
            elif space != self.w:
                if space != MC and not DRAWN.match(space) and any(t.strip() for t in e.itertext()):
                    self.saw.add("foreign")
            elif self.word(e, kind, out, stack):
                continue
            if space == self.w and kind == "p":
                stack.append("\n")
            stack.extend(reversed(e))
            if space == self.w and kind == "p" and out and not out[-1].endswith("\n"):
                out.append("\n")  # a text box's paragraph inside another
        return "".join(out)

    def word(self, e: ElementTree.Element, kind: str, out: list[str], stack: list) -> bool:
        """One element of Word's own. True when nothing below it is to be read."""
        if kind in ("del", "moveFrom"):
            self.saw.add("changes")
            return True
        if kind in ("pPr", "rPr", "tblPr", "trPr", "tcPr"):
            self.settle(e)
            return True
        if kind in ("delText", "instrText", "sectPr"):
            return True
        if kind == "sdtPr":
            # Word fills a bound box from another part of the file when it opens it.
            if any(_split(x)[1] == "dataBinding" for x in e.iter()):
                self.saw.add("bound")
            return True
        if kind in ("ins", "moveTo"):
            self.saw.add("changes")
        elif kind in ("altChunk", "subDoc"):
            self.saw.add("other")
        elif kind in ("drawing", "pict", "object"):
            self.saw.add("pictures")
        elif kind in ("bdo", "dir"):
            self.saw.add("order")
        elif kind in ("fldSimple", "fldChar"):
            if e.get(f"{{{self.w}}}dirty") not in (None, "0", "false", "off"):
                self.saw.add("bound")
            self.saw.add("fields")
            step = e.get(f"{{{self.w}}}fldCharType")
            if step == "begin":
                self.fields.append("code")
            elif step == "separate" and self.fields:
                self.fields[-1] = "result"
            elif step == "end" and self.fields:
                self.fields.pop()
        elif kind == "r":
            rtl = any(name == "rtl" and self.on(x) for pr in e if _split(pr) == (self.w, "rPr") for name, x in self.properties(pr))
            if rtl:
                said = "".join(t.text or "" for t in e.iter(f"{{{self.w}}}t"))
                if said.strip() and not RIGHT_TO_LEFT.search(said):
                    self.saw.add("order")
        elif kind == "t":
            if len(e):
                self.saw.add("foreign")
            if "code" in self.fields and (e.text or "").strip():
                self.saw.add("hidden")
            out.append("".join(e.itertext()))
            return True
        elif kind in ("tab", "ptab"):
            out.append("\t")
        elif kind in ("br", "cr"):
            out.append("\n")
        elif kind == "noBreakHyphen":
            out.append("-")
        elif kind == "sym":
            code = e.get(f"{{{self.w}}}char") or ""
            out.append(chr(int(code, 16)) if re.fullmatch(r"[0-9A-Fa-f]{4}", code) and not 0xD800 <= int(code, 16) < 0xE000 else "\ufffd")
        elif kind in self.notes:
            self.notes[kind].append(e.get(f"{{{self.w}}}id") or "")
        return False


NOTES = {
    "changes": "The file has tracked changes. It was read as if they were all accepted.",
    "notes": "The file has footnotes or endnotes, which are compared after the main text.",
    "pictures": "The file has pictures or drawings. Words inside a picture were not read.",
    "fields": "The file has fields, whose words Word can work out anew. They were read as the file last held them.",
    "raised": "The file has raised or lowered characters, such as a small 2 after a 10. They were compared as ordinary ones.",
}
DOUBTS = {
    "either": "The file holds two versions of one passage, and which one is shown depends on the program that opens it.",
    "foreign": "The file has text inside elements that are not Word's own, and Word can leave that text out.",
    "hidden": "The file has text, or a style in use, that is set to be hidden. Word does not show hidden text. It was compared with the rest.",
    "order": "The file turns the direction of some text round, so it can be shown in another order than it is written.",
    "bound": "The file has boxes or fields that Word fills again when it opens the file, so it can show other words there.",
    "other": "The file brings in another document, which was not read.",
}
ALWAYS = ["Page headers, page footers, comments and automatic list numbers are not part of the text compared.",
          "Words that are crossed out, too pale or too small to see, or in a font that draws other signs, were compared like the rest."]


def _links(z: zipfile.ZipFile, names: dict[str, str], part: str) -> dict[str, list[str]]:
    """The parts another part names, by kind: ``part`` is "" for the file itself."""
    folder, _, base = part.rpartition("/")
    rels = f"{folder}/_rels/{base}.rels".lstrip("/")
    out: dict[str, list[str]] = {}
    if rels.lower() not in names:
        return out
    for r in _tree(_part(z, names[rels.lower()])):
        prefix = next((x for x in LINKS if (r.get("Type") or "").startswith(x)), None)
        if r.tag != RELATIONSHIP or not prefix:
            continue
        kind, target = r.get("Type")[len(prefix):], r.get("Target") or ""
        where = "" if r.get("TargetMode") == "External" else target[1:] if target.startswith("/") else f"{folder}/{target}".lstrip("/")
        out.setdefault(kind, []).append(where)
    return out


def _hiding(root: ElementTree.Element, w: str) -> tuple[set[str], bool]:
    """The styles that hide text, themselves or through the style they build on, and whether plain text is hidden too.
    A style that turns hiding off again is still counted: to say so once too often costs a look, not a wrong answer."""
    story = _Story(w, set(), False)
    hides = lambda e: any(name == "vanish" and story.on(x) for name, x in story.properties(e))  # noqa: E731
    val, styles = f"{{{w}}}val", root.findall(f"{{{w}}}style")
    ids = {s: s.get(f"{{{w}}}styleId") or "" for s in styles}
    hiding = {ids[s] for s in styles if hides(s)}
    while True:
        more = {ids[s] for s in styles for b in s.findall(f"{{{w}}}basedOn") if b.get(val) in hiding} - hiding
        if not more:
            break
        hiding |= more
    first = {ids[s] for s in styles if s.get(f"{{{w}}}default") not in (None, "0", "false", "off")}
    return hiding, bool(first & hiding) or any(hides(d) for d in root.findall(f"{{{w}}}docDefaults"))


def _word(data: bytes) -> dict:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError, EOFError, NotImplementedError) as e:
        raise CannotRead("The file is damaged. " + PASTE) from e
    names: dict[str, str] = {}
    for n in z.namelist():
        if n.lower().lstrip("/") in names:
            raise CannotRead("The file holds two parts of one name, so two programs can show two texts. " + PASTE)
        names[n.lower().lstrip("/")] = n
    mains = _links(z, names, "").get("officeDocument", [])
    if len(mains) > 1:
        raise CannotRead("The file names two main texts, so two programs can show two texts. " + PASTE)
    if not mains:
        raise CannotRead("This is not a Word file. " + PASTE)

    def one(kind: str) -> ElementTree.Element | None:
        found = links.get(kind, [])
        if len(found) > 1:
            raise CannotRead(ODD)
        return _tree(_part(z, names.get(found[0].lower(), found[0]))) if found else None

    if not mains[0].lower().startswith("word/"):
        raise CannotRead("This is not a Word file. " + PASTE)
    root, links = _tree(_part(z, names.get(mains[0].lower(), mains[0]))), _links(z, names, mains[0])
    w, kind = _split(root)
    if kind != "document" or w not in FORMS:
        raise CannotRead(ODD)
    styles = one("styles")
    story = _Story(w, *(_hiding(styles, w) if styles is not None else (set(), False)))
    if story.hides_all:
        story.saw.add("hidden")
    text = story.text(root)
    # Only the notes the text refers to: Word shows no other.
    for part, reference, name in (("footnotes", "footnoteReference", "footnote"), ("endnotes", "endnoteReference", "endnote")):
        wanted = list(dict.fromkeys(story.notes[reference]))
        if not wanted:
            continue
        story.saw.add("notes")
        held = one(part)
        found = {} if held is None else {n.get(f"{{{w}}}id"): n for n in reversed(held.findall(f"{{{w}}}{name}"))}
        for i in wanted:
            if i not in found:
                raise CannotRead("The file refers to a note it does not hold. " + PASTE)
            text += "\n" + story.text(found[i])
    return {"text": text, "notes": [NOTES[k] for k in NOTES if k in story.saw] + ALWAYS, "doubts": [DOUBTS[k] for k in DOUBTS if k in story.saw]}


def read(data: bytes) -> dict:
    """`{"text", "notes", "doubts"}`, or `{"error"}` in words for the reader."""
    try:
        if data.startswith(b"PK\x03\x04"):
            return _word(data)
        if data.startswith(b"%PDF-"):
            raise CannotRead("This page cannot read the words printed in a PDF. " + PASTE)
        if data.startswith(b"\xd0\xcf\x11\xe0"):
            raise CannotRead("This is an older Word file, or one locked with a password. Save it as .docx, or: " + PASTE[0].lower() + PASTE[1:])
        if data.startswith(b"{\\rtf"):
            raise CannotRead("This page does not read RTF files. " + PASTE)
        notes: list[str] = []
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = data.decode("utf-16", "replace")
        else:
            try:
                text = data.decode("utf-8-sig")
            except UnicodeDecodeError:
                text = data.decode("cp1252", "replace")
                notes.append("The file is not in UTF-8. It was read as Windows text, so a rare character can differ.")
        if "\0" in text:
            raise CannotRead("This is not a text or Word file. " + PASTE)
        return {"text": text, "notes": notes, "doubts": []}
    except CannotRead as e:
        return {"error": str(e)}


def read_json(data: bytes) -> str:
    return json.dumps(read(data))
