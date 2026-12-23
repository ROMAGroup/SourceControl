//! Which licence a text is (docs/outside.md, threat T168). A text is only
//! called by a licence's plain name when nothing in it is left beside that
//! licence's own words, a copyright line and a heading: terms someone added
//! make it another licence, which a person has to read.

use std::collections::HashSet;

/// Our copy of each text a plain name stands for. Kept word for word.
const TEXTS: &[(&str, &str)] = &[
    ("MIT", include_str!("licences/MIT.txt")),
    ("MIT", MIT_NAMES),
    ("MIT-0", include_str!("licences/MIT-0.txt")),
    ("BSD", include_str!("licences/BSD-2-Clause.txt")),
    ("BSD", include_str!("licences/BSD-3-Clause.txt")),
    ("BSD", BSD_WORDS),
    ("ISC", include_str!("licences/ISC.txt")),
    ("ISC", ISC_WORDS),
    ("Zlib", include_str!("licences/Zlib.txt")),
    ("BSL-1.0", include_str!("licences/BSL-1.0.txt")),
    ("Unlicense", include_str!("licences/Unlicense.txt")),
    ("Apache-2.0", include_str!("licences/Apache-2.0.txt")),
    ("Apache-2.0", APACHE_NOTICE),
    ("OFL-1.1", include_str!("licences/OFL-1.1.txt")),
    ("CC0-1.0", include_str!("licences/CC0-1.0.txt")),
];
const MIT_NAMES: &str = "The MIT License (MIT). MIT/X11 License. MIT License, also known as the Expat License. NON-INFRINGEMENT. sub-license. This project is licensed under the MIT license. Licensed under the MIT license. See http://opensource.org/licenses/MIT https://opensource.org/license/mit/";
/// Wordings of the BSD licences that differ from our copies and mean the same.
const BSD_WORDS: &str = "BSD 3-Clause License. BSD 2-Clause License. The BSD 3-Clause License. New BSD License. Modified BSD License. Simplified BSD License. All rights reserved. * Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer. * Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution. BY THE REGENTS AND CONTRIBUTORS \"AS IS\" AND ANY EXPRESS. IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE. nor the names of any contributors may be used. nor the names of other contributors may be used. Neither the names of. BY THE AUTHORS AND CONTRIBUTORS \"AS IS\". BY THE AUTHOR AND CONTRIBUTORS \"AS IS\". The views and conclusions contained in the software and documentation are those of the authors and should not be interpreted as representing official policies, either expressed or implied, of. The name of the author may not be used to endorse or promote products derived from this software without specific prior written permission";
const ISC_WORDS: &str = "This file is automatically added by @npmcli/template-oss. Do not edit. ISC License. The ISC License. THE SOFTWARE IS PROVIDED \"AS IS\" AND THE COPYRIGHT HOLDER DISCLAIMS ALL WARRANTIES. THE SOFTWARE IS PROVIDED \"AS IS\" AND NPM DISCLAIMS ALL WARRANTIES";
const APACHE_NOTICE: &str = "Copyright 2026 Someone Licensed under the Apache License, Version 2.0 (the \"License\"); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0 https://www.apache.org/licenses/LICENSE-2.0 Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an \"AS IS\" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.";

/// Words that no name or heading needs, and a term someone added may.
const SAYS_SOMETHING: &[&str] = &[
    "not",
    "no",
    "never",
    "only",
    "except",
    "unless",
    "must",
    "may",
    "shall",
    "cannot",
    "sell",
    "sold",
    "sale",
    "commercial",
    "noncommercial",
    "non",
    "permission",
    "permitted",
    "prohibited",
    "forbidden",
    "restricted",
    "gpl",
    "lgpl",
    "agpl",
    "gnu",
    "use",
    "used",
    "files",
    "free",
];

/// Where a licence leaves room for a name.
const NAME_GOES_HERE: &[[&str; 2]] = &[
    ["provided", "by"],
    ["name", "of"],
    ["the", "name"],
    ["event", "shall"],
];
/// Most words of a name there, and of a heading above it all.
const NAME: usize = 8;
const HEADING: usize = 4;
/// Most words of a copyright line.
const COPYRIGHT: usize = 14;

/// The words of a line. Scripts that put no space between words count each
/// letter as one, or a whole sentence would be a single word.
fn words(line: &str) -> impl Iterator<Item = String> + '_ {
    line.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .flat_map(|w| {
            if w.chars().any(|c| c >= '\u{e00}') {
                w.chars().map(String::from).collect()
            } else {
                vec![w.to_lowercase()]
            }
        })
}

fn says_something(w: &str) -> bool {
    SAYS_SOMETHING.contains(&w)
}

/// A line that names who holds the copyright, and says nothing else. The old
/// "All rights reserved" may end it, or stand under one (`after`).
fn is_copyright(line: &str, after: bool) -> bool {
    const RESERVED: [&str; 3] = ["all", "rights", "reserved"];
    if after && words(line).eq(RESERVED) {
        return true;
    }
    let l = line
        .trim_start_matches(|c: char| !c.is_alphanumeric() && c != '(' && c != '\u{a9}')
        .to_lowercase();
    // `(c)` also starts an item of a list, so there a year goes with it.
    let named = ["copyright", "portions copyright"];
    let signed = ["(c)", "\u{a9}"];
    if !(named.iter().any(|k| l.starts_with(k))
        || signed.iter().any(|k| l.starts_with(k)) && l.contains(|c: char| c.is_ascii_digit()))
    {
        return false;
    }
    // Addresses say nothing, whatever they are made of.
    let bare: Vec<&str> = l
        .split_whitespace()
        .filter(|w| !w.contains('@') && !w.contains("://"))
        .collect();
    let bare = bare.join(" ");
    let mut all: Vec<String> = words(&bare).collect();
    if all.ends_with(&RESERVED.map(String::from)) {
        all.truncate(all.len() - 3);
    }
    // A second sentence is a term, not a name. `Inc.` and `J.` end none.
    let sentences = bare
        .match_indices(". ")
        .filter(|(i, _)| {
            let before = words(&bare[..*i]).last().unwrap_or_default();
            before.chars().count() > 1
                && !["inc", "ltd", "co", "corp", "st", "sta", "jr", "dr"].contains(&before.as_str())
                && !words(&bare[*i..]).take(3).eq(RESERVED)
        })
        .count();
    sentences == 0 && all.len() <= COPYRIGHT && !all.iter().any(|w| says_something(w))
}

/// Whether `text` holds words beside those of the licence `family`.
fn has_more(text: &str, family: &str) -> bool {
    let known: Vec<Vec<String>> = TEXTS
        .iter()
        .filter(|(f, _)| *f == family)
        .map(|(_, t)| words(t).collect())
        .collect();
    let three: HashSet<&[String]> = known.iter().flat_map(|k| k.windows(3)).collect();
    let mut after = false;
    let mine: Vec<String> = text
        .lines()
        .filter(|l| {
            if !l.trim().is_empty() {
                after = is_copyright(l, after);
            }
            !after
        })
        .flat_map(words)
        .collect();
    let mut covered = vec![false; mine.len()];
    for i in 0..mine.len().saturating_sub(2) {
        if three.contains(&mine[i..i + 3]) {
            covered[i..i + 3].fill(true);
        }
    }
    let Some(first) = covered.iter().position(|c| *c) else {
        return true;
    };
    let mut i = 0;
    while i < mine.len() {
        if covered[i] {
            i += 1;
            continue;
        }
        let end = (i..mine.len()).find(|&j| covered[j]).unwrap_or(mine.len());
        let run = &mine[i..end];
        let slot = i >= 2
            && NAME_GOES_HERE
                .iter()
                .any(|[a, b]| mine[i - 2] == *a && mine[i - 1] == *b);
        let room = if slot {
            NAME
        } else if i < first {
            HEADING
        } else {
            0
        };
        if run.len() > room || run.iter().any(|w| says_something(w)) {
            return true;
        }
        i = end;
    }
    false
}

/// The licence a text is, as an SPDX id. Looks for the sentences that make
/// each one what it is; a text with none of them, or with more beside them,
/// is `unknown`. The Creative Commons ones other than CC0, and those that ask
/// for source code, are known by name only: every one of these but
/// `CC-BY-4.0` has a person look at it anyway.
pub fn recognise(text: &str) -> &'static str {
    let id = by_its_words(text);
    let family = match id {
        "BSD-2-Clause" | "BSD-3-Clause" => "BSD",
        "0BSD" => "ISC",
        i => i,
    };
    if TEXTS.iter().any(|(f, _)| *f == family) && has_more(text, family) {
        return "unknown";
    }
    id
}

fn by_its_words(text: &str) -> &'static str {
    let t = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
        .replace(['\u{201c}', '\u{201d}'], "\"")
        .replace(['\u{2018}', '\u{2019}'], "'");
    let has = |s: &str| t.contains(s);
    // Conditions added to a licence make it another one, and so does a file
    // long enough to hold several.
    if [
        "commons clause",
        "business source license",
        "server side public license",
        "elastic license",
        "non-commercial use only",
        "noncommercial use only",
        "non-commercial purposes only",
        "additional condition",
        "additional restriction",
    ]
    .iter()
    .any(|s| has(s))
    {
        return "unknown";
    }
    let start = |s: &str| t.chars().take(600).collect::<String>().contains(s);
    if start("gnu affero general public license") {
        return "AGPL-3.0";
    }
    if start("gnu lesser general public license") {
        return if start("version 2.1") {
            "LGPL-2.1"
        } else {
            "LGPL-3.0"
        };
    }
    if start("gnu general public license") {
        return if start("version 2") {
            "GPL-2.0"
        } else {
            "GPL-3.0"
        };
    }
    if start("mozilla public license") && has("2.0") {
        return "MPL-2.0";
    }
    if has("apache license") && has("version 2.0") && has("terms and conditions for use") {
        return "Apache-2.0";
    }
    let short = t.len() < 4000;
    // The usual text with the right to sell taken out.
    if has("to deal in the software") && !has("sell") {
        return "unknown";
    }
    // Before MIT: it has the same first and last sentence.
    if has("boost software license") {
        return "BSL-1.0";
    }
    if short
        && has("permission is hereby granted, free of charge")
        && (has("the software is provided \"as is\"") || has("the software is provided 'as is'"))
    {
        return if has("the above copyright notice and this permission notice") {
            "MIT"
        } else {
            "MIT-0"
        };
    }
    if short && has("redistribution and use in source and binary forms") {
        return if has("neither the name") {
            "BSD-3-Clause"
        } else {
            "BSD-2-Clause"
        };
    }
    if has("permission to use, copy, modify, and/or distribute this software for any purpose") {
        return if has("provided that the above copyright notice") {
            "ISC"
        } else {
            "0BSD"
        };
    }
    if has("this is free and unencumbered software released into the public domain") {
        return "Unlicense";
    }
    if has("sil open font license") && has("1.1") {
        return "OFL-1.1";
    }
    if has("altered source versions must be plainly marked as such") {
        return "Zlib";
    }
    if has("cc0 1.0") {
        return "CC0-1.0";
    }
    // Longest names first: each shorter one is part of a longer one.
    for (name, id) in [
        (
            "attribution-noncommercial-sharealike 4.0",
            "CC-BY-NC-SA-4.0",
        ),
        (
            "attribution-noncommercial-noderivatives 4.0",
            "CC-BY-NC-ND-4.0",
        ),
        ("attribution-noncommercial 4.0", "CC-BY-NC-4.0"),
        ("attribution-sharealike 4.0", "CC-BY-SA-4.0"),
        ("attribution-noderivatives 4.0", "CC-BY-ND-4.0"),
        ("attribution 4.0", "CC-BY-4.0"),
    ] {
        if has(name) {
            return id;
        }
    }
    if has("all rights reserved") && !has("permission is") && !has("redistribution") {
        return "all-rights-reserved";
    }
    "unknown"
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDED: &[&str] = &[
        "This software may not be used in commercial games.",
        "You may not sell this software.",
        "The files in art/ are under the GNU General Public License, version 3.",
        "The files in art/ are Copyright Bob. All rights reserved.",
        "Copyright Bob, who does not allow use in games.",
        "Companies pay Bob first and then ask him for a key to it all here.",
        "Copyright (c) 2026 Ann. Every company that ships it owes Ann ten percent of its revenue.",
        "(c) Every company that ships it owes Ann ten percent of all of its revenue, each year.",
        "Copyright (c) 2026 Ann. Kommerzielle Nutzung ist verboten.",
        "\u{672c}\u{8f6f}\u{4ef6}\u{7981}\u{6b62}\u{7528}\u{4e8e}\u{4efb}\u{4f55}\u{5546}\u{4e1a}\u{7528}\u{9014}\u{3002}",
    ];

    #[test]
    fn t168_our_copy_of_each_text_is_recognised_and_nothing_more() {
        for (id, text) in TEXTS.iter().filter(|(_, t)| t.len() > 700) {
            let id = match *id {
                "BSD" if text.starts_with("Copyright") => "BSD-2-Clause",
                "BSD" => continue,
                "Apache-2.0" if text.starts_with("Copyright") => continue,
                i => i,
            };
            let named = format!(
                "The Thing\n\nCopyright (c) 2019-2026 Ann & Bob <a@example.com>\nAll rights reserved.\n\n{text}"
            );
            assert_eq!(recognise(text), id);
            assert_eq!(recognise(&named), id, "{id} with a name");
            for a in ADDED {
                for t in [format!("{text}\n{a}\n"), format!("{a}\n\n{text}")] {
                    let r = recognise(&t);
                    assert!(r == "unknown" || r.starts_with("GPL"), "{id}: {a}: {r}");
                }
            }
        }
    }

    #[test]
    fn t168_other_ways_to_write_it_are_the_same_licence() {
        let bsd = include_str!("licences/BSD-2-Clause.txt");
        let three = bsd
            .replace(
                "THIS SOFTWARE IS",
                "3. Neither the name of Ann's Workshop Ltd nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.\n\nTHIS SOFTWARE IS",
            )
            .replace("THE COPYRIGHT HOLDERS AND", "THE REGENTS AND")
            .replace("THE COPYRIGHT HOLDER OR", "ANN'S WORKSHOP LTD OR");
        assert_eq!(recognise(&three), "BSD-3-Clause");
        let mit = include_str!("licences/MIT.txt");
        assert_eq!(recognise(&mit.replace('"', "\u{201d}")), "MIT");
        // As expressjs/express has it (RV96-27).
        let express = mit
            .replace('"', "'")
            .replacen("MIT License", "(The MIT License)", 1);
        assert_eq!(recognise(&express), "MIT");
        assert_eq!(recognise(&mit.replace("and/or sell", "")), "unknown");
        // A word or two put in.
        for (a, b) in [
            ("any person", "any academic person"),
            ("free of charge", "free of charge for students"),
            ("to permit persons", "to permit friendly persons"),
            ("restriction,", "restriction, noncommercially,"),
            ("so, subject", "so, at home, subject"),
        ] {
            assert!(mit.contains(a), "{a}");
            assert_eq!(recognise(&mit.replace(a, b)), "unknown", "{b}");
        }
        assert_eq!(recognise(&format!("{mit}\n{bsd}")), "unknown");
    }
}
