//! HTML escaping, file-name slugs and the shell shared by every page.

/// Escapes text for element content and quoted attribute values.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// A file name that cannot leave the site: `[A-Za-z0-9._-]`, never a leading `.`.
pub fn slug(s: &str) -> String {
    if s.is_empty() {
        return "_".to_string();
    }
    s.chars()
        .enumerate()
        .map(|(i, c)| match c {
            '.' if i == 0 => '_',
            'A'..='Z' | 'a'..='z' | '0'..='9' | '.' | '_' | '-' => c,
            _ => '_',
        })
        .collect()
}

/// `20261205T120000Z` or `2026-12-05T12:00:00Z` -> `2026-12-05 12:00`, else `?`.
pub fn when(s: &str) -> String {
    let b = s.as_bytes();
    let digits =
        |r: std::ops::Range<usize>| b.get(r).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    let at = |i: usize, c: u8| b.get(i) == Some(&c);
    if s.len() == 16 && at(8, b'T') && at(15, b'Z') && digits(0..8) && digits(9..15) {
        format!(
            "{}-{}-{} {}:{}",
            &s[0..4],
            &s[4..6],
            &s[6..8],
            &s[9..11],
            &s[11..13]
        )
    } else if s.len() >= 16
        && at(4, b'-')
        && at(7, b'-')
        && at(10, b'T')
        && at(13, b':')
        && digits(0..4)
        && digits(5..7)
        && digits(8..10)
        && digits(11..13)
        && digits(14..16)
    {
        format!("{} {}", &s[0..10], &s[11..16])
    } else {
        "?".to_string()
    }
}

/// A sortable table. `head` is `(label, numeric)`; cells are already escaped.
pub fn table(id: &str, head: &[(&str, bool)], rows: &[Vec<String>]) -> String {
    let rows: Vec<(String, Vec<String>)> = rows
        .iter()
        .map(|cells| (String::new(), cells.clone()))
        .collect();
    table_attrs(id, head, &rows)
}

/// Like `table`, with attributes on each row (`attrs` is raw, e.g. ` data-tier="solid"`).
pub fn table_attrs(id: &str, head: &[(&str, bool)], rows: &[(String, Vec<String>)]) -> String {
    let attrs = |numeric: bool| {
        if numeric {
            " class=\"num\" data-num"
        } else {
            ""
        }
    };
    let ths: String = head
        .iter()
        .map(|(label, num)| format!("<th{}>{}</th>", attrs(*num), esc(label)))
        .collect();
    let trs: String = rows
        .iter()
        .map(|(row_attrs, row)| {
            let tds: String = row
                .iter()
                .zip(head)
                .map(|(cell, (_, num))| format!("<td{}>{cell}</td>", attrs(*num)))
                .collect();
            format!("<tr{row_attrs}>{tds}</tr>\n")
        })
        .collect();
    format!(
        "<div class=\"scroll\"><table id=\"{}\" data-sortable>\n<thead><tr>{ths}</tr></thead>\n<tbody>\n{trs}</tbody>\n</table></div>",
        esc(id)
    )
}

/// The controls that filter the rows of `table_id` (a table, or an element holding tables).
/// Hidden until `site.js` runs: without script they would do nothing.
pub fn filters(table_id: &str, with_tier: bool, with_severity: bool, with_kernel: bool) -> String {
    let id = esc(table_id);
    let mut out = format!(
        "<form class=\"filters\" hidden>\n\
<p><label for=\"{id}-q\">search</label><input id=\"{id}-q\" type=\"search\" data-filter-for=\"{id}\"></p>\n"
    );
    let select = |name: &str, label: &str, options: &[&str]| {
        let opts: String = options
            .iter()
            .map(|o| format!("<option>{o}</option>"))
            .collect();
        format!(
            "<p><label for=\"{id}-{name}\">{label}</label><select id=\"{id}-{name}\" data-filter=\"{name}\">{opts}</select></p>\n"
        )
    };
    if with_tier {
        out.push_str(&select(
            "tier",
            "tier",
            &["all", "solid", "triage", "patch"],
        ));
    }
    if with_severity {
        out.push_str(&select(
            "severity",
            "minimum severity",
            &["any", "4", "7", "9"],
        ));
    }
    if with_kernel {
        out.push_str(&format!(
            "<p><input id=\"{id}-kernel\" type=\"checkbox\" data-filter=\"kernel\"><label for=\"{id}-kernel\">show kernel</label></p>\n"
        ));
    }
    out.push_str(&format!(
        "<p><output id=\"{id}-count\" for=\"{id}-q\" aria-live=\"polite\"></output></p>\n</form>"
    ));
    out
}

/// The controls of the components table: search by name, and only rows with a known licence.
/// Hidden until `site.js` runs.
pub fn licence_filters(table_id: &str) -> String {
    let id = esc(table_id);
    format!(
        "<form class=\"filters\" hidden>\n\
<p><label for=\"{id}-q\">name</label><input id=\"{id}-q\" type=\"search\" data-filter-for=\"{id}\"></p>\n\
<p><input id=\"{id}-licence\" type=\"checkbox\" data-filter=\"licence\"><label for=\"{id}-licence\">with licence only</label></p>\n\
<p><output id=\"{id}-count\" for=\"{id}-q\" aria-live=\"polite\"></output></p>\n</form>"
    )
}

/// The navigation entry marked as the current page.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    Fleet,
    Cve,
    Packages,
    Sbom,
    None,
}

/// A complete page. `depth` is the number of directories between the page and the site root.
pub fn page(title: &str, depth: usize, active: Nav, now: &str, body: &str) -> String {
    let root = "../".repeat(depth);
    let links = [
        (Nav::Fleet, "index.html", "Fleet"),
        (Nav::Cve, "cve/index.html", "CVE"),
        (Nav::Packages, "packages.html", "Packages"),
        (Nav::Sbom, "sbom.html", "SBOM"),
    ]
    .iter()
    .map(|(nav, href, label)| {
        let current = if *nav == active {
            " aria-current=\"page\""
        } else {
            ""
        };
        format!("<a href=\"{root}{href}\"{current}>{label}</a>")
    })
    .collect::<Vec<_>>()
    .join("\n");
    let title = esc(title);
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<title>{title} · tabularium</title>\n\
<link rel=\"stylesheet\" href=\"{root}style.css\">\n\
<script src=\"{root}site.js\" defer></script>\n</head>\n<body>\n\
<a class=\"skip\" href=\"#main\">Skip to content</a>\n\
<header>\n<nav aria-label=\"Main\">\n{links}\n</nav>\n</header>\n\
<main id=\"main\">\n<h1>{title}</h1>\n{body}\n</main>\n\
<footer>generated {} UTC</footer>\n</body>\n</html>\n",
        when(now)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esc_escapes_markup() {
        assert_eq!(esc(r#"a<b>&"c'"#), "a&lt;b&gt;&amp;&quot;c&#39;");
    }
    #[test]
    fn slug_keeps_safe_names() {
        assert_eq!(slug("CVE-2026-94300"), "CVE-2026-94300");
    }
    #[test]
    fn slug_cannot_leave_the_site() {
        assert_eq!(slug("../x"), "_._x");
        assert_eq!(slug("a/b c"), "a_b_c");
        assert_eq!(slug(""), "_");
        assert_eq!(slug(".git"), "_git");
    }
    #[test]
    fn when_reads_both_formats() {
        assert_eq!(when("20261205T120000Z"), "2026-12-05 12:00");
        assert_eq!(when("2026-12-05T10:51:07Z"), "2026-12-05 10:51");
        assert_eq!(when("soon"), "?");
    }
    #[test]
    fn table_marks_numeric_columns_and_scrolls() {
        let t = table(
            "t",
            &[("host", false), ("n", true)],
            &[vec!["a".into(), "1".into()]],
        );
        assert!(t.starts_with("<div class=\"scroll\"><table id=\"t\" data-sortable>"));
        assert!(t.contains("<th class=\"num\" data-num>n</th>"));
        assert!(t.contains("<tr><td>a</td><td class=\"num\" data-num>1</td></tr>"));
    }
    #[test]
    fn table_attrs_puts_attributes_on_rows() {
        let t = table_attrs(
            "t",
            &[("a", false)],
            &[(" data-tier=\"solid\"".to_string(), vec!["x".into()])],
        );
        assert!(t.contains("<tr data-tier=\"solid\"><td>x</td></tr>"));
    }
    #[test]
    fn filters_have_only_the_controls_asked() {
        let f = filters("t", false, false, true);
        assert!(f.starts_with("<form class=\"filters\" hidden>"));
        assert!(f.contains("<label for=\"t-q\">search</label><input id=\"t-q\" type=\"search\" data-filter-for=\"t\">"));
        assert!(f.contains("<label for=\"t-kernel\">show kernel</label>"));
        assert!(!f.contains("<select"));
        let f = filters("t", true, true, false);
        assert!(f.contains("<label for=\"t-tier\">tier</label><select id=\"t-tier\" data-filter=\"tier\"><option>all</option><option>solid</option><option>triage</option><option>patch</option></select>"));
        assert!(f.contains("<label for=\"t-severity\">minimum severity</label><select id=\"t-severity\" data-filter=\"severity\"><option>any</option><option>4</option><option>7</option><option>9</option></select>"));
        assert!(!f.contains("kernel"));
    }
    #[test]
    fn page_links_are_relative_to_its_depth() {
        let p = page("skitarii", 2, Nav::None, "20261205T120000Z", "<p>x</p>");
        assert!(p.contains(r#"href="../../style.css""#));
        assert!(p.contains(r#"href="../../cve/index.html""#));
        assert!(p.contains("<title>skitarii · tabularium</title>"));
        assert!(p.contains(r#"<html lang="en">"#));
    }
}
