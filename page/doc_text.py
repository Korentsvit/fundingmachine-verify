"""The words of a document the reader received, for the comparison on the certificate page (docs/HOSTED_PAGE.md, section
13). Runs in the reader's browser under Pyodide, on the standard library alone. A Word file is read from its main text:
insertions kept, deletions left out, and whatever could not be read is said."""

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
    # Word writes no document type. One could only define entities that grow without end.
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data or data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        raise CannotRead("The file is not written the way Word writes one. " + PASTE)
    try:
        return ElementTree.fromstring(data)
    except (ElementTree.ParseError, ValueError, LookupError) as e:
        raise CannotRead("The text inside the file is damaged. " + PASTE) from e


def _name(e: ElementTree.Element) -> str:
    return e.tag.rsplit("}", 1)[-1] if isinstance(e.tag, str) else ""


def _attribute(e: ElementTree.Element, name: str) -> str | None:
    return next((v for k, v in e.attrib.items() if k.rsplit("}", 1)[-1] == name), None)


def _hidden(run: ElementTree.Element) -> bool:
    for pr in run:
        if _name(pr) == "rPr":
            return any(_name(x) == "vanish" and _attribute(x, "val") not in ("0", "false", "off") for x in pr)
    return False


def _paragraphs(root: ElementTree.Element, saw: set[str]) -> str:
    out: list[str] = []
    # Walked with a stack of its own: a file can nest deeper than Python may recurse.
    stack: list[tuple[ElementTree.Element | str, None]] = [(root, None)]
    while stack:
        e, _ = stack.pop()
        if isinstance(e, str):
            out.append(e)
            continue
        kind = _name(e)
        if kind in ("del", "moveFrom"):
            saw.add("changes")
            continue
        if kind in ("ins", "moveTo"):
            saw.add("changes")
        if kind in ("Fallback", "delText", "instrText", "pPr", "rPr", "sectPr"):
            continue  # Fallback repeats, for older programs, what Choice beside it says
        if kind == "altChunk":
            saw.add("other")
        if kind in ("drawing", "pict", "object"):
            saw.add("pictures")
        if kind == "r" and _hidden(e):
            saw.add("hidden")
        if kind == "t":
            out.append(e.text or "")
        elif kind in ("tab", "ptab"):
            out.append("\t")
        elif kind in ("br", "cr"):
            out.append("\n")
        elif kind == "noBreakHyphen":
            out.append("-")
        elif kind == "sym":
            code = _attribute(e, "char") or ""
            out.append(chr(int(code, 16)) if re.fullmatch(r"[0-9A-Fa-f]{4}", code) and not 0xD800 <= int(code, 16) < 0xE000 else "\ufffd")
        elif kind in ("footnoteReference", "endnoteReference"):
            saw.add("notes")
        if kind == "p":
            stack.append(("\n", None))
        stack.extend((child, None) for child in reversed(e))
        if kind == "p" and out and not out[-1].endswith("\n"):
            out.append("\n")  # a text box's paragraph inside another
    return "".join(out)


NOTES = {
    "changes": "The file has tracked changes. It was read as if they were all accepted.",
    "hidden": "The file has hidden text, which Word does not show. It was compared with the rest.",
    "notes": "The file has footnotes or endnotes, which are compared after the main text.",
    "pictures": "The file has pictures or drawings. Words inside a picture were not read.",
    "other": "The file holds another document inside it, which was not read.",
}


def _word(data: bytes) -> dict:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError, EOFError, NotImplementedError) as e:
        raise CannotRead("The file is damaged. " + PASTE) from e
    names = z.namelist()
    main = "word/document.xml"
    if "_rels/.rels" in names:
        for r in _tree(_part(z, "_rels/.rels")):
            if (_attribute(r, "Type") or "").endswith("/officeDocument"):
                main = (_attribute(r, "Target") or main).lstrip("/")
    if not main.startswith("word/"):
        raise CannotRead("This is not a Word file. " + PASTE)
    saw: set[str] = set()
    text = _paragraphs(_tree(_part(z, main)), saw)
    for part in ("word/footnotes.xml", "word/endnotes.xml"):
        if "notes" in saw and part in names:
            text += "\n" + _paragraphs(_tree(_part(z, part)), saw)
    return {"text": text, "notes": [NOTES[k] for k in NOTES if k in saw]
            + ["Page headers, page footers, comments and automatic list numbers are not part of the text compared."]}


def read(data: bytes) -> dict:
    """`{"text", "notes"}`, or `{"error"}` in words for the reader."""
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
        return {"text": text, "notes": notes}
    except CannotRead as e:
        return {"error": str(e)}


def read_json(data: bytes) -> str:
    return json.dumps(read(data))
