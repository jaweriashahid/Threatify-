// Text that goes into the database: Postgres text cannot hold NUL, and a
// half emoji (a lone UTF-16 surrogate, e.g. from cutting a string in the
// middle of one) makes the whole request invalid.
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

function cleanText(value, maxCharacters = 0) {
  let text = String(value ?? "").replace(/\u0000/g, "").replace(LONE_SURROGATE, "\ufffd");
  if (maxCharacters > 0) {
    const characters = Array.from(text);           // whole characters, not UTF-16 units
    if (characters.length > maxCharacters) text = characters.slice(0, maxCharacters).join("");
  }
  return text;
}

module.exports = { cleanText };
