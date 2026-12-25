// Word files for the browser runs (certificate.mjs, live.mjs).
import { crc32 } from "node:zlib";

// A Word file as Word stores one, without its compression: enough of a zip for one part and what names it.
export function docx(paragraphs, more = "") {
  const x = (t) => t.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  const parts = [["_rels/.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'],
    ["word/document.xml", `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>${paragraphs.map((t) => `<w:p><w:r><w:t xml:space="preserve">${x(t)}</w:t></w:r></w:p>`).join("")}${more}</w:body></w:document>`]];
  const front = [], list = [];
  let at = 0;
  for (const [name, text] of parts) {
    const n = Buffer.from(name), d = Buffer.from(text), h = Buffer.alloc(30), c = Buffer.alloc(46);
    h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4); h.writeUInt32LE(crc32(d), 14); h.writeUInt32LE(d.length, 18); h.writeUInt32LE(d.length, 22); h.writeUInt16LE(n.length, 26);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt32LE(crc32(d), 16); c.writeUInt32LE(d.length, 20); c.writeUInt32LE(d.length, 24); c.writeUInt16LE(n.length, 28); c.writeUInt32LE(at, 42);
    front.push(h, n, d); list.push(c, n); at += 30 + n.length + d.length;
  }
  const end = Buffer.alloc(22), dir = Buffer.concat(list);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(parts.length, 8); end.writeUInt16LE(parts.length, 10); end.writeUInt32LE(dir.length, 12); end.writeUInt32LE(at, 16);
  return Buffer.concat([...front, dir, end]);
}
// A paragraph only some versions of Word show, so no page can say which words the reader sees.
export const TWO_TEXTS = '<mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"><mc:Choice Requires="zz"/><mc:Fallback><w:p><w:r><w:t>not so</w:t></w:r></w:p></mc:Fallback></mc:AlternateContent>';
