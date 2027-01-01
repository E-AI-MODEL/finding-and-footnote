// What happens when sources disagree, as the code does it. Every line follows a rule in the engine layer (named behind it), so a change
// there needs a change here. `rules.test.tsx` holds the order of the news against the code.
export const DISAGREE = [
  ["Both stay visible", "Two sources that contradict each other are both shown, with name, value and date. Project SIL compares them and leaves the verdict to you."],
  ["Affected and fixed versions", "The news follows the CVE record, in the newest version that its author published. The version before it stays next to it, with its date. NVD’s product list is held against it: agreeing counts as a second place, an older value is shown as behind."],                       // fixes.rows, fixes._nvd
  ["Severity", "The rating of the record’s own author comes first. If the author gave none, the rating that another party, such as CISA, added to the record is used. The name stands next to it, and Project SIL adds no score of its own."],                       // fixes._metrics, fixes._rating
  ["Used in attacks", "One source that says so is enough to report it. The card names that source, says whether a second one was found, and shows apart whether CISA’s list has it."],        // early.sign, early._attack
  ["Copies", "A list that takes over what another one says adds no second voice."],            // marks.FOLLOWS
  ["CISA questions", "Repeated copies of the same dated KEV addition produce one question per vulnerability. All observations and evidence links stay attached; different addition dates remain separate."], // inquiry.candidates
  ["Counter-checks", "An incomplete GitHub search leaves a question open. A claim about who published a reference first also needs a complete, dated NVD response."],
  ["No answer", "A source that did not answer, or answered with something unreadable, is named, and the result says that news can be missing. Silence never counts as “no”."],    // sourceWarnings, fixes._exploited
] as const;

export const ORDER = ["used in attacks", "severe and seen in a second place", "seen in a second place, or rated high or critical", "the rating", "the newest first"] as const;      // fixes.report
