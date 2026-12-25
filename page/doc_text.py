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
# What Word itself puts around the text of a drawing or a text box. Whole names only: Word leaves out what it does not know.
DRAWN = {
    *(f"http://schemas.openxmlformats.org/drawingml/2006/{x}" for x in
      ("main", "wordprocessingDrawing", "picture", "chart", "diagram", "lockedCanvas", "chartDrawing")),
    *(f"http://purl.oclc.org/ooxml/drawingml/{x}" for x in
      ("main", "wordprocessingDrawing", "picture", "chart", "diagram", "lockedCanvas", "chartDrawing")),
    *(f"http://schemas.microsoft.com/office/word/2010/wordprocessing{x}" for x in ("Shape", "Group", "Canvas", "Drawing", "Ink")),
    "http://schemas.microsoft.com/office/drawing/2010/main", "http://schemas.microsoft.com/office/drawing/2014/main",
    "urn:schemas-microsoft-com:vml", "urn:schemas-microsoft-com:office:office", "urn:schemas-microsoft-com:office:word",
}
# Fields Word leaves as the file last held them until someone asks for them anew. It works out any other by itself.
KEPT = {"HYPERLINK", "TOC", "REF", "PAGEREF", "SEQ", "CITATION", "BIBLIOGRAPHY", "ADDIN"}
OFF = ("0", "false", "off")
RIGHT_TO_LEFT = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")


def _split(e: ElementTree.Element) -> tuple[str, str]:
    space, brace, name = e.tag.rpartition("}")
    return (space[1:], name) if brace else ("", name)


class _Story:
    """One Word file's text, and what was seen on the way: ``notes`` to say, ``doubts`` that rule out "the same"."""

    def __init__(self, w: str, hiding: set[str] = frozenset(), turning: set[str] = frozenset(), renews: bool = False,
                 striking: set[str] = frozenset()):
        self.w, self.m = w, FORMS[w]
        # The styles that hide text, turn it round or cross it out, with "" among them when text of no style is meant too.
        self.hiding, self.turning, self.renews, self.striking = hiding, turning, renews, striking
        self.drawn = 0  # how many drawings the walk is inside
        self.saw: set[str] = set()
        self.fields: list[list] = []  # each open field: its code so far, and whether the walk is still in the code
        self.notes: dict[str, list[str]] = {"footnoteReference": [], "endnoteReference": []}

    def on(self, e: ElementTree.Element) -> bool:
        return e.get(f"{{{self.w}}}val") not in OFF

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
            elif name in ("pStyle", "rStyle", "tblStyle"):
                style = x.get(f"{{{self.w}}}val")
                if style in self.hiding:
                    self.saw.add("hidden")
                if style in self.striking:
                    self.saw.add("struck")
                if name == "tblStyle" and style in self.turning:
                    self.saw.add("order")
            elif name in ("strike", "dstrike") and self.on(x):
                self.saw.add("struck")
            elif name == "bidiVisual" and self.on(x):
                self.saw.add("order")  # the columns of the table stand from right to left
            elif name in ("cellDel", "cellMerge") or (name == "del" and e.tag == f"{{{self.w}}}trPr"):
                self.saw.add("removed")
            elif name == "vertAlign" and x.get(f"{{{self.w}}}val") != "baseline":
                self.saw.add("raised")

    def turned(self, e: ElementTree.Element, holder: str, setting: str, style: str) -> bool:
        """Whether a run or a paragraph is set to run from the right, and holds words but no right-to-left letter."""
        own = [x for pr in e if _split(pr) == (self.w, holder) for x in self.properties(pr)]
        if not ("" in self.turning or any((name == setting and self.on(x)) or (name == style and x.get(f"{{{self.w}}}val") in self.turning)
                                          for name, x in own)):
            return False
        said = "".join("".join(t.itertext()) for t in e.iter(f"{{{self.w}}}t"))
        return bool(said.strip()) and not RIGHT_TO_LEFT.search(said)

    def field(self, code: str) -> None:
        name = (code.split() or [""])[0].upper()
        self.saw.add("fields" if name in KEPT and not self.renews else "bound")

    def text(self, root: ElementTree.Element, depth: int = 0) -> str:
        if depth > 20:
            raise CannotRead(ODD)
        out: list[str] = []
        # Walked with a stack of its own: a file can nest deeper than Python may recurse.
        stack: list[ElementTree.Element | str | None] = [root]
        while stack:
            e = stack.pop()
            if isinstance(e, str):
                out.append(e)
                continue
            if e is None:
                self.drawn -= 1
                continue
            space, kind = _split(e)
            if space == MC and kind == "AlternateContent":
                # Word shows the first Choice it understands, or else the Fallback. Which one is not for this page to say.
                read = [self.text(x, depth + 1) for x in e if _split(x) in ((MC, "Choice"), (MC, "Fallback"))]
                if (MC, "Fallback") not in [_split(x) for x in e]:
                    read.append("")  # a program that knows none of the choices shows nothing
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
                known = space == MC or (space in DRAWN and self.drawn and kind not in ("ext", "extLst"))
                if not known and any(t.strip() for t in e.itertext()):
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
        if kind == "instrText" and self.fields and self.fields[-1][1]:
            self.fields[-1][0] += "".join(e.itertext())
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
            self.drawn += 1
            stack.append(None)
        elif kind in ("bdo", "dir"):
            self.saw.add("order")
        elif kind in ("fldSimple", "fldChar"):
            if e.get(f"{{{self.w}}}dirty") not in (None, *OFF):
                self.saw.add("bound")
            step = e.get(f"{{{self.w}}}fldCharType")
            if kind == "fldSimple":
                self.field(e.get(f"{{{self.w}}}instr") or "")
            elif step == "begin":
                self.fields.append(["", True])
            elif step in ("separate", "end") and self.fields:
                if self.fields[-1][1]:
                    self.field(self.fields[-1][0])
                self.fields[-1][1] = False
                if step == "end":
                    self.fields.pop()
        elif kind == "r":
            if self.turned(e, "rPr", "rtl", "rStyle"):
                self.saw.add("order")
        elif kind == "p":
            if self.turned(e, "pPr", "bidi", "pStyle"):
                self.saw.add("order")
            # A paragraph whose end is deleted runs into the next one once the change is accepted.
            gone = any(_split(x) == (self.w, "del") for pr in e.findall(f"{{{self.w}}}pPr") for r in pr.findall(f"{{{self.w}}}rPr") for x in r)
            if gone and any("".join(t.itertext()).strip() for t in e.iter(f"{{{self.w}}}t")):
                self.saw.add("removed")
        elif kind == "t":
            if len(e):
                self.saw.add("foreign")
            if any(inside for _, inside in self.fields) and (e.text or "").strip():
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
    "struck": "The file has crossed-out text, or a style in use that crosses text out. A reader takes such words as removed, and they were compared with the rest.",
    "order": "The file turns the direction of some text round, so it can be shown in another order than it is written.",
    "bound": "The file has boxes or fields that Word fills again when it opens the file, so it can show other words there.",
    "removed": "The file marks a table row, a cell or the end of a paragraph as deleted. Word leaves it out once the change is accepted.",
    "other": "The file brings in another document, which was not read.",
}
ALWAYS = ["Page headers, page footers, comments and automatic list numbers are not part of the text compared.",
          "Words that are too pale or too small to see, covered by a picture, or in a font that draws other signs, were "
          "compared like the rest."]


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


def _styles(root: ElementTree.Element, w: str) -> tuple[set[str], set[str], set[str]]:
    """The styles that hide text, those that turn it round and those that cross it out, themselves or through the style they build on, with "" when
    text of no style is meant too. A style that turns the setting off again is still counted: to say so once too often
    costs a look, not a wrong answer."""
    story, val, styles = _Story(w), f"{{{w}}}val", root.findall(f"{{{w}}}style")
    ids = {s: s.get(f"{{{w}}}styleId") or "" for s in styles}

    def having(settings: tuple, row_settings: tuple = ()) -> set[str]:
        def sets(e: ElementTree.Element) -> bool:
            return (any(name in settings and story.on(x) for name, x in story.properties(e))
                    or any(name in row_settings and story.on(x) for row in e.iter(f"{{{w}}}trPr") for name, x in story.properties(row)))

        found = {ids[s] for s in styles if sets(s)}
        while True:
            more = {ids[s] for s in styles for b in s.findall(f"{{{w}}}basedOn") if b.get(val) in found} - found
            if not more:
                break
            found |= more
        first = {ids[s] for s in styles if s.get(f"{{{w}}}default") not in (None, *OFF)}
        if first & found or any(sets(d) for d in root.findall(f"{{{w}}}docDefaults")):
            found.add("")
        return found

    # "hidden" straight under a style only keeps the style itself out of Word's lists.
    return having(("vanish",), ("hidden",)), having(("rtl", "bidi", "bidiVisual")), having(("strike", "dstrike"))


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
    styles, settings = one("styles"), one("settings")
    renews = settings is not None and any(x.get(f"{{{w}}}val") not in OFF for x in settings.iter(f"{{{w}}}updateFields"))
    hiding, turning, striking = _styles(styles, w) if styles is not None else (set(), set(), set())
    story = _Story(w, hiding, turning, renews, striking)
    if "" in story.hiding:
        story.saw.add("hidden")
    if "" in story.striking:
        story.saw.add("struck")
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
    return {"text": text, "notes": [NOTES[k] for k in NOTES if k in story.saw] + ALWAYS, "doubts": [DOUBTS[k] for k in DOUBTS if k in story.saw],
            "word_file": True}


def read(data: bytes) -> dict:
    """`{"text", "notes", "doubts"}`, with "word_file" for a Word file, or `{"error"}` in words for the reader."""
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
