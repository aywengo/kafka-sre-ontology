// A tiny made-up classifier for the tests. It knows a few tool names and holds the rest.
const LOOKUP = {
  "acme_shop/peek_basket": "wave",
  "acme_shop/count_widgets": "wave",
  "acme_shop/smash_till": "wave", // used by a test that adds smash_till as `wild`
  "toybox/peek_box": "wave",
  "toybox/peek_lid": "wave", // used by a test that adds peek_lid with no class
};

export function judge(name) {
  return { mood: LOOKUP[name] ?? "halt", note: "made up" };
}

export async function judgeLater(name) {
  return judge(name);
}
