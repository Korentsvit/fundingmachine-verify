"""page/doc_text.py: the words of a received Word or text file, and a plain reason wherever they cannot be read."""

import io
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "page"))

import doc_text  # noqa: E402

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
RELS = ('<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="{}"/></Relationships>')


def docx(body: str, head: str = "", target: str = "word/document.xml", w: str = W, **parts: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("_rels/.rels", RELS.format(target))
        z.writestr("word/document.xml", f'<?xml version="1.0"?>{head}<w:document xmlns:w="{w}" '
                   'xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" '
                   f'xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"><w:body>{body}</w:body></w:document>')
        for name, text in parts.items():
            z.writestr(f"word/{name}.xml", f'<w:x xmlns:w="{w}">{text}</w:x>')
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
    assert words(docx(p("strict"), w="http://purl.oclc.org/ooxml/wordprocessingml/main")) == ["strict"]


def test_tracked_changes_are_read_as_accepted_and_said():
    got = doc_text.read(docx(p("dose ", "<w:del><w:r><w:delText>10</w:delText></w:r></w:del>", "<w:ins><w:r><w:t>100</w:t></w:r></w:ins>",
                              "<w:moveFrom><w:r><w:t>gone</w:t></w:r></w:moveFrom>")))
    assert got["text"].split() == ["dose", "100"] and doc_text.NOTES["changes"] in got["notes"]


def test_hidden_text_counts_and_is_said():
    got = doc_text.read(docx(p("seen", "<w:r><w:rPr><w:vanish/></w:rPr><w:t> unseen</w:t></w:r>")))
    assert got["text"].split() == ["seen", "unseen"] and doc_text.NOTES["hidden"] in got["notes"]
    got = doc_text.read(docx(p('<w:r><w:rPr><w:vanish w:val="0"/></w:rPr><w:t>seen</w:t></w:r>')))
    assert doc_text.NOTES["hidden"] not in got["notes"]


def test_a_text_box_is_read_once_and_apart_from_the_words_around_it():
    box = "<w:txbxContent>" + p("in the box") + "</w:txbxContent>"
    got = words(docx(p("before", f"<w:r><mc:AlternateContent><mc:Choice>{box}</mc:Choice><mc:Fallback>{box}</mc:Fallback></mc:AlternateContent></w:r>", "after")))
    assert got == ["before", "in", "the", "box", "after"]


def test_footnotes_fields_and_formulas():
    body = p("text", '<w:r><w:instrText>PAGE</w:instrText><w:footnoteReference w:id="1"/></w:r>', "<m:oMath><m:r><m:t>x</m:t></m:r></m:oMath>")
    got = doc_text.read(docx(body, footnotes=p("the note")))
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
    assert doc_text.read("\ufeffcaf\u00e9".encode("utf-8")) == {"text": "caf\u00e9", "notes": []}
    assert doc_text.read("caf\u00e9".encode("utf-16"))["text"] == "caf\u00e9"
    got = doc_text.read("caf\u00e9".encode("cp1252"))
    assert got["text"] == "caf\u00e9" and "not in UTF-8" in got["notes"][0]


def test_a_damaged_file_never_raises():
    whole = docx(p("some text here") * 20, footnotes=p("n"))
    for i in range(0, len(whole), 7):
        got = doc_text.read(whole[:i] + bytes([whole[i] ^ 0xFF]) + whole[i + 1:])
        assert "text" in got or "error" in got
