"""The three pages (page/, docs/HOSTED_PAGE.md sections 11, 12 and 14): each one file whose only script and style are
inline and pinned by hash, sharing modules of their own, loading nothing from elsewhere, and asking only the hosts their
policy names."""

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_page  # noqa: E402

PAGES = {name: build_page.page_text(name) for name in build_page.PAGES}  # as served, with look.css in the style
MODULE = (ROOT / "page" / build_page.MODULE).read_text(encoding="utf-8")
SCRIPTS = {name: build_page.inline(html, "script") for name, html in PAGES.items()} | {build_page.MODULE: MODULE}
SCRIPTS["certificates.mjs"] = (ROOT / "page" / "certificates.mjs").read_text(encoding="utf-8")
SCRIPTS["company.mjs"] = (ROOT / "page" / "company.mjs").read_text(encoding="utf-8")
SCRIPTS["flow.mjs"] = (ROOT / "page" / "flow.mjs").read_text(encoding="utf-8")
SCRIPTS["ring.mjs"] = (ROOT / "page" / "ring.mjs").read_text(encoding="utf-8")
SCRIPTS["compare.mjs"] = (ROOT / "page" / "compare.mjs").read_text(encoding="utf-8")


def _doc_policy() -> str:
    doc = (ROOT / "docs" / "HOSTED_PAGE.md").read_text(encoding="utf-8")
    return re.findall(r"```\n(default-src [^\n]*)\n```", doc)[1]


def test_the_policy_the_build_writes_is_the_one_the_specification_requires():
    assert build_page.POLICY == _doc_policy()
    filled = build_page.policy(*PAGES.values())
    assert "'unsafe-eval'" not in filled and "'unsafe-inline'" not in filled
    assert "HASH" not in filled
    for html in PAGES.values():
        assert build_page.csp_hash(build_page.inline(html, "script")) in filled
    assert filled.count("'sha256-") == 2 * len(PAGES) + 1


@pytest.mark.parametrize("name", build_page.PAGES)
def test_one_inline_script_and_style_and_nothing_loaded_from_elsewhere(name):
    html = PAGES[name]
    assert len(re.findall(r"<script\b", html)) == 1 and 'type="module"' in html
    assert len(re.findall(r"<style\b", html)) == 1
    assert not re.search(r"<script[^>]*\bsrc=", html)
    # Two files of the site's own, the icon and the typeface, and no other.
    assert re.findall(r"<link\b[^>]*>", html) == ['<link rel="icon" href="icon.svg" type="image/svg+xml">']
    assert re.findall(r"url\(([^)]*)\)", html) == ["mona-sans.woff2"]
    assert not re.search(r"<img\b|<iframe\b|@import", html)
    assert not re.search(r"<[^>]*\s(?:on[a-z]+|style)=", html)  # no inline event handlers, no inline style attributes
    parts = {"index.html": ["./certificates.mjs", "./compare.mjs", "./company.mjs", "./ring.mjs"],
             "many.html": ["./certificates.mjs", "./company.mjs", "./compare.mjs", "./flow.mjs"], "anchors.html": ["./ring.mjs"]}
    assert re.findall(r'from "([^"]+)"', SCRIPTS[name]) == ["./common.mjs", *parts.get(name, [])]


@pytest.mark.parametrize("name", SCRIPTS)
def test_no_script_turns_text_into_markup_or_code(name):
    script = SCRIPTS[name]
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function", script)
    assert not re.search(r"localStorage|sessionStorage|indexedDB|document\.cookie|sendBeacon|XMLHttpRequest|WebSocket", script)


def test_the_pages_ask_only_the_hosts_their_policy_allows():
    connect = re.search(r"connect-src ([^;]*);", build_page.POLICY).group(1).split()
    allowed = {c for c in connect if c.startswith("https://")}
    consts = dict(re.findall(r'^const (MIRROR|RECORD) = "(https://[^"/]+)', SCRIPTS["anchors.html"], re.M))
    explorers = re.search(r"^export const EXPLORERS = \[(.*?)\];", MODULE, re.M).group(1)
    assert set(consts.values()) | set(re.findall(r'"(https://[^"/]+)"', explorers)) | {"https://dns.google", "https://cloudflare-dns.com"} == allowed
    # Every request goes through get(), in the module, and get() is called only with those constants, the explorers or a
    # file of the site's own that site.json names.
    # The exceptions are the certificate page's questions to the Ledger and to the two DNS resolvers, tested below.
    assert {name: len(re.findall(r"\bfetch\(", s)) for name, s in SCRIPTS.items() if "fetch(" in s} == {"certificates.mjs": 1, "common.mjs": 1, "company.mjs": 1}
    for name, script in SCRIPTS.items():
        for arg in re.findall(r"(?<![.\w])(?<!function )get\(([^,)]+)", script):
            assert re.match(r'`\$\{(base|RECORD|origin)\}|site\.(wheel\.file|roots_file|anchors_file|example\.file)$|"site\.json"$|"doc_text\.py"$', arg.strip()), (name, arg)


def test_the_ledger_is_asked_about_the_certificates_keys_only_when_the_reader_presses_the_button():
    script = SCRIPTS["certificates.mjs"]
    assert re.findall(r'^const KEYS = "(.*?)";$', script, re.M) == ["https://fundingmachine-ledger.vercel.app/api/keys"]
    assert re.findall(r"\bfetch\((.*?), \{(.*?)\}\);", script) == [
        ("`${KEYS}?did=${encodeURIComponent(did)}`",
         ' cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(20000) ')]
    assert not re.search(r"(?<!function )\baskKey\(", script)
    presses = r'(?:(?:button|whose)\.addEventListener\("click"|form\.addEventListener\("submit")|^(?:async )?function |const askLedger = '
    # many.html asks in one place, askLedger, and that only from its two buttons.
    for name, call, times in (("index.html", "askKey", 2), ("many.html", "askLedger", 2), ("many.html", "listedAt", 1)):
        calls = [m.start() for m in re.finditer(rf"\b{call}\(", SCRIPTS[name])]
        assert len(calls) == times
        for at in calls:
            assert re.findall(presses, SCRIPTS[name][:at], re.M)[-1].endswith(('"click"', '"submit"'))
    asks = [m.start() for m in re.finditer(r"\baskKey\(", SCRIPTS["many.html"])]
    assert len(asks) == 1 and re.findall(presses, SCRIPTS["many.html"][:asks[0]], re.M)[-1] == "const askLedger = "


def test_a_companys_address_is_only_ever_the_one_the_reader_typed():
    """Section 15: asked only when the reader presses the button, of two named resolvers, and never suggested by a file."""
    module, script = SCRIPTS["company.mjs"], SCRIPTS["index.html"]
    assert re.findall(r'=> `(https://[^/`]+)/', module) == ["https://dns.google", "https://cloudflare-dns.com"]
    assert re.findall(r"\bfetch\((\w+)\(name\)", module) == ["address"] and "import" not in re.sub(r"//.*", "", module)
    assert re.findall(r"(?<!function )domainOf\((.*?)\)", script) == ["input.value"]
    assert re.findall(r"listedAt\((.*?)\)", script) == ["domain, did"]
    question = script.split("function companyQuestion(", 1)[1].split("\nfunction ", 1)[0]
    assert question.index('addEventListener("submit"') < question.index("domainOf(") < question.index("listedAt(")
    # A record is the address's claim. The key confirms nothing back, so no word may say more than that.
    assert "The key itself does not confirm this: an address could list another company's key." in module
    assert script.count("see that you claim") == 1 and "comes from you" not in PAGES["index.html"]
    assert "taking it away does not undo" in PAGES["index.html"]
    assert "input.value =" not in script and not re.search(r'id: "company"[^}]*value:', script)
    # Many at once: the list begins with the files' names and no address, and only the reader's own words follow.
    many = SCRIPTS["many.html"]
    assert re.findall(r"list\.value = (.*);", many) == ['companies || rows.filter((r) => r.key).map((r) => `${r.name}\\t`).join("\\n")']
    assert re.findall(r"(?<!\.)\bcompanies = (.*?);", many) == ['""', '""', "list.value"]
    assert re.findall(r"readList\((.*?), ", many) == ["list.value"] and "could learn which companies applied to you" in many


def test_the_certificate_page_sends_nothing_the_reader_gave():
    """Its one message out says only that it is ready, and only to the Ledger's page that opened it; it hears no other
    origin (section 12.3)."""
    script = SCRIPTS["index.html"]
    assert re.findall(r"postMessage\((.*?)\);", script) == ['{ fm: "fm-verify/ready", version: 1 }, o']
    assert re.search(r'^const HANDOFF_ORIGINS = \["https://api\.fundingmachine\.ai"\];$', script, re.M)
    listener = script.split('window.addEventListener("message", (e) => {', 1)[1]
    assert listener.strip().startswith("if (!HANDOFF_ORIGINS.includes(e.origin)) return;")


def test_the_comparison_is_the_pages_own_word_and_never_the_verdicts():
    script = SCRIPTS["index.html"]
    assert "It is not part of the verdict" in script
    assert not re.search(r"\bimport\b|\bdocument\b\.|\bwindow\b|\bfetch\b", re.sub(r"//.*", "", SCRIPTS["compare.mjs"]))


def test_every_page_wears_the_one_look():
    """page/look.css in each page's own style, and the same bar above each, with the page itself marked in it."""
    look = (ROOT / "page" / build_page.LOOK).read_text(encoding="utf-8").strip()
    bars = {name: re.search(r'<header class="site">.*?</header>', html, re.S).group(0) for name, html in PAGES.items()}
    assert all(look in build_page.inline(html, "style") for html in PAGES.values())
    assert len({b.replace(' aria-current="page"', "") for b in bars.values()}) == 1
    for name, bar in bars.items():
        assert re.findall(r'<a href="([^"]*)" aria-current="page"', bar) == ["./" if name == "index.html" else name]
    # Nothing a drawing program wrote travels with the icon.
    icon = (ROOT / "page" / "icon.svg").read_text(encoding="utf-8")
    assert "metadata" not in icon and len(icon) < 600


def test_the_figures_draw_only_what_they_are_given():
    """The ring reads the site's own anchors.json and nothing else; the flow asks for nothing, and says when it is empty."""
    assert re.findall(r"(?<![.\w])get\((.*?)\)", SCRIPTS["ring.mjs"]) == ["site.anchors_file"]
    # Under the ring, wherever it stands: what the numbers count, where they come from, and the table its label promises.
    for name in ("index.html", "anchors.html"):
        assert 'id="fig-note"><h2>What these numbers count</h2>' in PAGES[name] and 'id="fig-table"' in PAGES[name]
    assert not re.search(r"\b(?:get|fetch)\(", SCRIPTS["flow.mjs"]) and "No file has been checked yet." in SCRIPTS["flow.mjs"]


def test_the_report_frame_is_sandboxed_with_nothing_allowed():
    assert 'el("iframe", { sandbox: "", title:' in MODULE


def test_the_words_never_vouch_for_a_document():
    """Standing ruling shows-the-work-never-proves-no-AI."""
    for name, html in PAGES.items():
        assert not re.search(r"human[- ]written|authentic\b|\boriginal\b|free of AI|verified by FundingMachine", html, re.I), name


def _filed(tmp_path: Path, **change) -> Path:
    header = bytes(68) + (1_792_260_000).to_bytes(4, "little") + bytes(8)
    entry = {"root": "ab", "size": 3, "bitcoin": {"attestations": [{"height": 7, "merkle_root": "00" * 32}, {"height": 9, "merkle_root": "11" * 32}]}}
    listing = {"anchors": [{**entry, "path": "p", "created": "2026-10-17T12:00:00.000Z", **change},
                           {**entry, "path": "q", "created": "2026-10-17T13:00:00.000Z", "bitcoin": {"status": "pending"}}],
               "hours": [{**entry, "window_start": "2026-10-17T11:00:00.000Z"}]}
    (tmp_path / "listing.json").write_text(json.dumps(listing), encoding="utf-8")
    (tmp_path / "headers.txt").write_text(f"# a comment\n7 {header.hex()}\n", encoding="utf-8")
    return tmp_path


def test_the_timeline_gives_each_anchor_its_first_block(tmp_path):
    got = build_page.timeline(_filed(tmp_path), "c" * 40)
    assert got["commit"] == "c" * 40
    assert [(a["kind"], a["at"][11:13], a["height"], a["block_time"]) for a in got["anchors"]] == [
        ("hour", "11", 7, 1_792_260_000), ("records", "12", 7, 1_792_260_000), ("records", "13", None, None)]


@pytest.mark.parametrize("attestation", [{"height": 8, "merkle_root": "00" * 32}, {"height": 7, "merkle_root": "22" * 32}])
def test_a_block_the_filed_headers_do_not_hold_stops_the_build(tmp_path, attestation):
    with pytest.raises(SystemExit):
        build_page.timeline(_filed(tmp_path, bitcoin={"attestations": [attestation]}), "c" * 40)


def test_the_newest_verdict_draws_every_anchor_its_listing_holds():
    directory, commit = build_page.newest_verdict()
    listing = json.loads((directory / "listing.json").read_text(encoding="utf-8"))
    assert len(build_page.timeline(directory, commit)["anchors"]) == len(listing["anchors"]) + len(listing["hours"])


def test_the_example_is_a_certificate_with_a_filed_valid_verdict():
    source = ROOT / build_page.EXAMPLE["source"]
    assert source.read_bytes().startswith(b"%PDF-")
    assert "**Verdict: valid.**" in (source.parent / "README.md").read_text(encoding="utf-8")


def test_the_roots_are_pinned_not_committed():
    assert {r["sha256"] for r in build_page.ROOTS} == {
        "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988",
        "e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2",
    }
    assert not list((ROOT / "page").glob("*.pem")) and not list((ROOT / "page").glob("*.crt"))


def test_the_default_commit_is_the_newest_verdicts():
    assert re.fullmatch(r"[0-9a-f]{40}", build_page.newest_verdict_commit() or "")


def _wheel(path: Path, name: str, version: str, licence: str, files: dict[str, str]) -> Path:
    import zipfile

    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"{name}-{version}.dist-info/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
                   f"{licence}\n\nLicense: not a header, the description\n")
        for n, text in files.items():
            z.writestr(f"{name}-{version}.dist-info/{n}", text)
    return path


def _pin(tmp_path: Path, data: bytes) -> tuple[dict, Path]:
    import hashlib

    whl = tmp_path / "fundingmachine_verify-0.2.0-py3-none-any.whl"
    whl.write_bytes(data)
    return {"tag": "v0.2.0", "commit": "a" * 40, "wheel": whl.name, "sha256": hashlib.sha256(data).hexdigest()}, whl


def test_the_release_wheel_is_kept_only_if_it_is_the_pinned_one(tmp_path):
    pin, whl = _pin(tmp_path, b"the release's wheel")
    assert build_page.release_wheel(pin, whl) == b"the release's wheel"
    for change in ({"sha256": "0" * 64}, {"tag": "v0.2"}, {"tag": "0.2.0"}, {"commit": "a" * 39},
                   {"wheel": "fundingmachine_verify-0.1.0-py3-none-any.whl"}):
        with pytest.raises(SystemExit):
            build_page.release_wheel({**pin, **change}, whl)
    other = tmp_path / "other.whl"
    other.write_bytes(b"the release's wheel")
    with pytest.raises(SystemExit):
        build_page.release_wheel(pin, other)


def test_the_licence_texts_are_pinned_from_each_project_at_the_version_served():
    assert [x["file"] for x in build_page.LICENCE_TEXTS] == ["LICENSE-pyodide.txt", "LICENSE-python.txt", "LICENSE-openssl.txt"]
    tags = {"LICENSE-pyodide.txt": "pyodide/pyodide/0.27.7/", "LICENSE-python.txt": "python/cpython/v3.12.7/",
            "LICENSE-openssl.txt": "openssl/openssl/OpenSSL_1_1_1w/"}
    for x in build_page.LICENCE_TEXTS:
        assert x["url"] == f"https://raw.githubusercontent.com/{tags[x['file']]}LICENSE"
        assert re.fullmatch(r"[0-9a-f]{64}", x["sha256"])
    assert build_page.PYODIDE == {"version": "0.27.7", "python": "3.12.7", "openssl": "1.1.1w"}


def test_notice_names_every_third_party_file_with_its_licence(tmp_path):
    fm = _wheel(tmp_path / "fundingmachine_verify-0.2.0-py3-none-any.whl", "fundingmachine_verify", "0.2.0",
                "License-Expression: Apache-2.0", {"licenses/LICENSE": "Apache"})
    _wheel(tmp_path / "cffi-1.17.1-cp312-cp312-pyodide_2024_0_wasm32.whl", "cffi", "1.17.1", "License: MIT",
           {"LICENSE": "MIT"})
    _wheel(tmp_path / "six-1.16.0-py2.py3-none-any.whl", "six", "1.16.0", "License: MIT", {})
    (tmp_path / "openssl-1.1.1w.zip").write_bytes(b"")
    info = {"fmverify": {"version": "0.2.0", "commit": "a" * 40, "tag": "v0.2.0", "changed": False,
                         "release": "https://github.com/Korentsvit/fundingmachine-verify/releases/tag/v0.2.0"},
            "wheel": {"file": fm.name},
            "roots": [{"name": r["name"], "authority": r["authority"], "url": r["url"], "sha256": r["sha256"],
                       "pinned": r["pinned"]} for r in build_page.ROOTS]}
    text = build_page.notice(tmp_path, info, build_page.LICENCE_TEXTS)
    assert "the release tagged v0.2.0 (commit " + "a" * 40 in text
    assert "Licence: Apache-2.0; its licence file is inside the wheel (fundingmachine_verify-0.2.0.dist-info/licenses/LICENSE)" in text
    assert "cffi 1.17.1" in text and "Licence, as its metadata states: MIT; its licence files are inside the wheel" in text
    assert "six 1.16.0" in text and "the wheel carries no licence file" in text
    assert "not a header" not in text
    assert "openssl-1.1.1w.zip" in text and "LICENSE-openssl.txt" in text
    for name in build_page.PYODIDE_FILES:
        assert name in text
    for r in build_page.ROOTS:
        assert r["url"] in text and r["sha256"] in text
    assert "No licence text accompanies either certificate" in text
    for x in build_page.LICENCE_TEXTS:
        assert f"{x['file']}: {x['of']}, from {x['url']} (SHA-256 {x['sha256']})" in text
    assert str(tmp_path) not in text
    assert chr(0x2013) not in text and chr(0x2014) not in text


def test_a_release_whose_wheel_lacks_what_the_pages_import_is_refused():
    import io
    import zipfile

    imported = {"fmverify/" + m.split(".")[1] + ".py": tuple(n.strip() for n in names.split(","))
                for script in SCRIPTS.values() for m, names in re.findall(r"from (fmverify\.\w+) import ([\w, ]+)", script)}
    assert imported == build_page.PAGE_NEEDS

    def wheel(**modules: str) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for name, text in modules.items():
                z.writestr(f"fmverify/{name}.py", text)
        return buf.getvalue()

    api, pdf, base58 = ((ROOT / "src" / "fmverify" / f"{n}.py").read_text(encoding="utf-8") for n in ("api", "pdf", "base58"))
    assert build_page.page_can_run(wheel(api=api, pdf=pdf, base58=base58)) == []
    assert build_page.page_can_run(wheel(api="def verify_json(s):\n    pass\n", pdf=pdf, base58=base58)) == ["verify", "bitcoin_heights"]
    assert build_page.page_can_run(wheel()) == ["verify", "verify_json", "bitcoin_heights", "extract", "ed25519_did_key"]
