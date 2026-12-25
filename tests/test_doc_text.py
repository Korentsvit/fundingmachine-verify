"""page/doc_text.py: the words of a received Word or text file, and a plain reason wherever they cannot be read."""

import io
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "page"))

import doc_text  # noqa: E402

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
STRICT = "http://purl.oclc.org/ooxml/wordprocessingml/main"
LINK = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"


def rels(*links: tuple[str, str]) -> str:
    return ('<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(f'<Relationship Id="r{i}" Type="{LINK}{kind}" Target="{target}"/>' for i, (kind, target) in enumerate(links)) + "</Relationships>")


def docx(body: str, head: str = "", target: str = "word/document.xml", w: str = W, top: str | None = None, also: tuple = (), **parts: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        if top != "":
            z.writestr("_rels/.rels", top or rels(("officeDocument", target)))
        z.writestr("word/document.xml", f'<?xml version="1.0"?>{head}<w:document xmlns:w="{w}" '
                   'xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:z="urn:zz" '
                   f'xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"><w:body>{body}</w:body></w:document>')
        if parts:
            z.writestr("word/_rels/document.xml.rels", rels(*((name, f"{name}.xml") for name in parts)))
        for name, text in parts.items():
            z.writestr(f"word/{name}.xml", f'<w:{name} xmlns:w="{w}">{text}</w:{name}>')
        for name, data in also:
            z.writestr(name, data)
    return buf.getvalue()


def p(*runs: str) -> str:
    return "<w:p>" + "".join(r if r.startswith("<") else f"<w:r><w:t>{r}</w:t></w:r>" for r in runs) + "</w:p>"


def words(data: bytes) -> list[str]:
    got = doc_text.read(data)
    assert "error" not in got, got
    return got["text"].split()


def test_a_word_split_over_runs_is_one_word_and_paragraphs_stay_apart():
    got = doc_text.read(docx(p("ten mi", "lligrams") + p("a day")))
    assert got["text"] == "ten milligrams\na day\n"


def test_tables_tabs_breaks_and_strict_files():
    cell = "<w:tc>{}</w:tc>".format
    assert words(docx("<w:tbl><w:tr>" + cell(p("dose")) + cell(p("10")) + "</w:tr></w:tbl>")) == ["dose", "10"]
    assert words(docx(p("a", "<w:r><w:tab/><w:t>b</w:t><w:br/><w:t>c</w:t><w:noBreakHyphen/><w:t>d</w:t></w:r>"))) == ["a", "b", "c-d"]
    assert words(docx(p("strict"), w=STRICT)) == ["strict"]


def test_tracked_changes_are_read_as_accepted_and_said():
    got = doc_text.read(docx(p("dose ", "<w:del><w:r><w:delText>10</w:delText></w:r></w:del>", "<w:ins><w:r><w:t>100</w:t></w:r></w:ins>",
                              "<w:moveFrom><w:r><w:t>gone</w:t></w:r></w:moveFrom>")))
    assert got["text"].split() == ["dose", "100"] and doc_text.NOTES["changes"] in got["notes"]


def test_hidden_text_counts_and_is_said():
    got = doc_text.read(docx(p("seen", "<w:r><w:rPr><w:vanish/></w:rPr><w:t> unseen</w:t></w:r>")))
    assert got["text"].split() == ["seen", "unseen"] and got["doubts"] == [doc_text.DOUBTS["hidden"]]
    got = doc_text.read(docx(p('<w:r><w:rPr><w:vanish w:val="0"/></w:rPr><w:t>seen</w:t></w:r>')))
    assert got["doubts"] == []


def test_a_text_box_is_read_once_and_apart_from_the_words_around_it():
    box = "<w:txbxContent>" + p("in the box") + "</w:txbxContent>"
    got = words(docx(p("before", f"<w:r><mc:AlternateContent><mc:Choice>{box}</mc:Choice><mc:Fallback>{box}</mc:Fallback></mc:AlternateContent></w:r>", "after")))
    assert got == ["before", "in", "the", "box", "after"]


def choice(first: str, second: str) -> str:
    return p("dose ", f'<mc:AlternateContent><mc:Choice Requires="zz"><w:r><w:t>{first}</w:t></w:r></mc:Choice>'
                      f'<mc:Fallback><w:r><w:t>{second}</w:t></w:r></mc:Fallback></mc:AlternateContent>', " mg")


def hidden_by(style: str, use: str) -> dict:
    return {"body": p(f"<w:r><w:rPr>{use}</w:rPr><w:t>a certified sentence</w:t></w:r>"), "styles": style}


FIELD = '<w:r><w:fldChar w:fldCharType="{}"/></w:r>'


def field(code: str, result: str) -> str:
    """A field, its code split over two runs as Word may split it."""
    return p(FIELD.format("begin"), *(f"<w:r><w:instrText>{c}</w:instrText></w:r>" for c in (code[:2], code[2:])), FIELD.format("separate"),
             result, FIELD.format("end"), " after")


VANISH = "<w:rPr><w:vanish/></w:rPr>"
UNSEEN = '<w:style w:type="character" w:styleId="A">' + VANISH + "</w:style>"
CHILD = '<w:style w:type="character" w:styleId="B"><w:basedOn w:val="A"/></w:style>'


@pytest.mark.parametrize("data, doubt", [
    (docx(choice("10", "100")), "either"),
    (docx(p("dose ", "<z:del><w:r><w:t>100</w:t></w:r></z:del>")), "foreign"),
    (docx(p("dose ", "<w:r><z:t>100</z:t></w:r>")), "foreign"),
    (docx(p("<w:r><w:t>1<z:x/>00</w:t></w:r>")), "foreign"),
    (docx(p(f'<x:r xmlns:x="{STRICT}"><x:t>100</x:t></x:r>')), "foreign"),
    (docx(p('<w:r><w:rPr><w:vanish z:val="0"/></w:rPr><w:t>unseen</w:t></w:r>')), "hidden"),
    (docx(**hidden_by(UNSEEN, '<w:rStyle w:val="A"/>')), "hidden"),
    (docx(**hidden_by(UNSEEN + CHILD, '<w:rStyle w:val="B"/>')), "hidden"),
    (docx(p('<w:pPr><w:pStyle w:val="A"/></w:pPr>', "unseen"), styles=UNSEEN), "hidden"),
    (docx(p("unseen"), styles=UNSEEN.replace("w:type", 'w:default="1" w:type')), "hidden"),
    (docx(p("unseen"), styles=f"<w:docDefaults><w:rPrDefault>{VANISH}</w:rPrDefault></w:docDefaults>"), "hidden"),
    (docx("<w:tbl><w:tr><w:trPr><w:hidden/></w:trPr><w:tc>" + p("unseen") + "</w:tc></w:tr></w:tbl>"), "hidden"),
    (docx(p(FIELD.format("begin"), "<w:r><w:instrText>REF x</w:instrText></w:r>", "unseen", FIELD.format("separate"), "7", FIELD.format("end"))), "hidden"),
    (docx(p("Not ", "<w:r><w:rPr><w:strike/></w:rPr><w:t>significant</w:t></w:r>")), "struck"),
    (docx(p("Not ", "<w:r><w:rPr><w:dstrike/></w:rPr><w:t>significant</w:t></w:r>")), "struck"),
    (docx(**hidden_by(UNSEEN.replace("w:vanish", "w:strike"), '<w:rStyle w:val="A"/>')), "struck"),
    (docx(p("unseen"), styles=UNSEEN.replace("w:type", 'w:default="1" w:type').replace("w:vanish", "w:strike")), "struck"),
    (docx(p('<w:bdo w:val="rtl"><w:r><w:t>12</w:t></w:r></w:bdo>')), "order"),
    (docx(p("<w:r><w:rPr><w:rtl/></w:rPr><w:t>10 20</w:t></w:r>")), "order"),
    (docx("<w:sdt><w:sdtPr><w:dataBinding/></w:sdtPr><w:sdtContent>" + p("10") + "</w:sdtContent></w:sdt>"), "bound"),
    (docx("<w:altChunk/>" + p("x")), "other"),
    (docx(p('<mc:AlternateContent><mc:Choice Requires="zz"><w:r><w:t>unseen</w:t></w:r></mc:Choice></mc:AlternateContent>')), "either"),
    (docx(p('<w:r><w:pict><q:x xmlns:q="urn:schemas-microsoft-com:office:none"><w:t>unseen</w:t></q:x></w:pict></w:r>')), "foreign"),
    (docx(p('<q:x xmlns:q="http://schemas.microsoft.com/office/word/2099/none"><w:r><w:t>unseen</w:t></w:r></q:x>')), "foreign"),
    (docx(p('<v:shape xmlns:v="urn:schemas-microsoft-com:vml"><w:r><w:t>outside a drawing</w:t></w:r></v:shape>')), "foreign"),
    (docx(field("DATE \\@ \"'100 mg'\"", "10 mg")), "bound"),
    (docx(field("PAGE", "7")), "bound"),
    (docx(p('<w:fldSimple w:instr=" DATE ">' + "<w:r><w:t>10 mg</w:t></w:r></w:fldSimple>")), "bound"),
    (docx(field("TOC", "Aims"), settings="<w:updateFields/>"), "bound"),
    (docx(p("<w:pPr><w:bidi/></w:pPr>", "12 34")), "order"),
    (docx(p('<w:pPr><w:pStyle w:val="A"/></w:pPr>', "12 34"), styles=UNSEEN.replace("w:vanish", "w:rtl")), "order"),
    (docx(p("12 34"), styles='<w:style w:default="1" w:styleId="N"><w:pPr><w:bidi/></w:pPr></w:style>'), "order"),
    (docx("<w:tbl><w:tblPr><w:bidiVisual/></w:tblPr><w:tr><w:tc>" + p("12") + "</w:tc></w:tr></w:tbl>"), "order"),
    (docx("<w:tbl><w:tr><w:trPr><w:del/></w:trPr><w:tc>" + p("gone") + "</w:tc></w:tr></w:tbl>"), "removed"),
    (docx("<w:tbl><w:tr><w:tc><w:tcPr><w:cellDel/></w:tcPr>" + p("gone") + "</w:tc></w:tr></w:tbl>"), "removed"),
    (docx(p("<w:pPr><w:rPr><w:del/></w:rPr></w:pPr>", "10") + p("20")), "removed"),
    (docx('<w:tbl><w:tblPr><w:tblStyle w:val="T"/></w:tblPr><w:tr><w:tc>' + p("unseen") + "</w:tc></w:tr></w:tbl>",
          styles='<w:style w:styleId="T"><w:trPr><w:hidden/></w:trPr></w:style>'), "hidden"),
])
def test_what_word_may_show_otherwise_is_a_doubt(data, doubt):
    got = doc_text.read(data)
    assert got.get("doubts") == [doc_text.DOUBTS[doubt]], got
    assert got["text"].strip() or doubt == "foreign"


def test_an_ordinary_file_raises_no_doubt():
    assert doc_text.read(docx(choice("10", "10"), styles=UNSEEN))["doubts"] == []  # a hiding style nothing uses
    rtl = "<w:r><w:rPr><w:rtl/></w:rPr><w:t>\u05e9\u05dc\u05d5\u05dd</w:t></w:r>"
    was = '<w:r><w:rPr><w:rPrChange w:id="1"><w:rPr><w:vanish/></w:rPr></w:rPrChange></w:rPr><w:t>seen</w:t></w:r>'
    assert doc_text.read(docx(p("text ", rtl, was) + "<z:mark/>"))["doubts"] == []
    got = doc_text.read(docx(field('HYPERLINK "https://example.org"', "here"), settings='<w:updateFields w:val="0"/>'))
    assert got["doubts"] == [] and got["text"].split() == ["here", "after"] and doc_text.NOTES["fields"] in got["notes"]
    listed = '<w:style w:styleId="L"><w:hidden/></w:style>'  # kept out of Word's list of styles, and hides nothing
    assert doc_text.read(docx(p('<w:pPr><w:pStyle w:val="L"/></w:pPr>', "seen"), styles=listed))["doubts"] == []
    hebrew = p("<w:pPr><w:bidi/></w:pPr>", "\u05e9\u05dc\u05d5\u05dd 12")
    assert doc_text.read(docx(hebrew))["doubts"] == []
    shape = ('<w:r><w:pict><v:shape xmlns:v="urn:schemas-microsoft-com:vml"><v:textbox><w:txbxContent>' + p("boxed")
             + "</w:txbxContent></v:textbox></v:shape></w:pict></w:r>")
    assert doc_text.read(docx(p("a ", shape)))["doubts"] == []


def test_footnotes_fields_and_formulas():
    body = p("text", '<w:r><w:instrText>PAGE</w:instrText><w:footnoteReference w:id="1"/></w:r>', "<m:oMath><m:r><m:t>x</m:t></m:r></m:oMath>")
    got = doc_text.read(docx(body, footnotes='<w:footnote w:id="1">' + p("the note") + '</w:footnote><w:footnote w:id="2">' + p("shown nowhere") + "</w:footnote>"))
    assert got["text"].split() == ["textx", "the", "note"] and doc_text.NOTES["notes"] in got["notes"]


@pytest.mark.parametrize("data, reason", [
    (b"%PDF-1.7 ...", "cannot read the words printed in a PDF"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1", "older Word file"),
    (b"{\\rtf1 x}", "RTF"),
    (b"PK\x03\x04 and nothing", "damaged"),
    (b"\x89PNG\r\n\x00\x00", "not a text or Word file"),
    (docx("", head='<!DOCTYPE x [<!ENTITY a "aaaa">]>'), "not written the way Word writes"),
    (docx("<w:p>")[:-40], "damaged"),
    (docx("<w:p>"), "damaged"),
    (docx(p("x"), target="xl/workbook.xml"), "not a Word file"),
    (docx(p("x"), target="word/gone.xml"), "no text part"),
    (docx(p("x"), top=""), "not a Word file"),
    (docx(p("x"), top=rels(("officeDocument", "word/document.xml"), ("officeDocument", "word/other.xml"))), "two main texts"),
    (docx(p("x"), also=(("Word/Document.xml", "<x/>"),)), "two parts of one name"),
    (docx(p("x"), w="urn:zz2"), "not written the way Word writes"),
    (docx(p("x", '<w:r><w:footnoteReference w:id="7"/></w:r>'), footnotes=""), "refers to a note"),
    (docx("<mc:AlternateContent><mc:Choice>" * 30 + "</mc:Choice></mc:AlternateContent>" * 30), "not written the way Word writes"),
    (docx("", top='<!DOCTYPE x [<!ENTITY a "aaaa">]><x/>'.encode("utf-16-le")), "not written the way Word writes"),
])
def test_what_cannot_be_read_says_why(data, reason):
    got = doc_text.read(data)
    assert set(got) == {"error"} and reason in got["error"]


def test_a_part_that_unpacks_past_the_limit_is_refused(monkeypatch):
    monkeypatch.setattr(doc_text, "MOST", 1000)
    assert "over 64 MiB" in doc_text.read(docx(p("x" * 5000)))["error"]


def test_deep_nesting_does_not_break_the_reader():
    deep = 20000
    assert words(docx("<w:sdt>" * deep + p("down here") + "</w:sdt>" * deep)) == ["down", "here"]


def test_plain_text_in_each_encoding():
    assert doc_text.read("\ufeffcaf\u00e9".encode("utf-8")) == {"text": "caf\u00e9", "notes": [], "doubts": []}
    assert doc_text.read("caf\u00e9".encode("utf-16"))["text"] == "caf\u00e9"
    got = doc_text.read("caf\u00e9".encode("cp1252"))
    assert got["text"] == "caf\u00e9" and "not in UTF-8" in got["notes"][0]


def test_a_damaged_file_never_raises():
    whole = docx(p("some text here") * 20, footnotes='<w:footnote w:id="1">' + p("n") + "</w:footnote>")
    for i in range(0, len(whole), 7):
        got = doc_text.read(whole[:i] + bytes([whole[i] ^ 0xFF]) + whole[i + 1:])
        assert "text" in got or "error" in got


def test_raised_characters_are_said():
    got = doc_text.read(docx(p("10", '<w:r><w:rPr><w:vertAlign w:val="superscript"/></w:rPr><w:t>2</w:t></w:r>')))
    assert got["text"].split() == ["102"] and doc_text.NOTES["raised"] in got["notes"]
