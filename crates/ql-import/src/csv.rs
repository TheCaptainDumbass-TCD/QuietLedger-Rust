//! A small RFC 4180 reader: quoted fields, doubled quotes, embedded line
//! breaks, CRLF or LF, and a leading byte order mark.

pub fn parse(text: &str) -> Vec<Vec<String>> {
    parse_limited(text, usize::MAX).unwrap_or_default()
}

/// As `parse`, but `None` once the text holds more than `max_fields` fields,
/// so a crafted file cannot multiply into a huge number of small strings.
pub fn parse_limited(text: &str, max_fields: usize) -> Option<Vec<Vec<String>>> {
    let mut fields = 0usize;
    let count = |n: &mut usize| -> Option<()> {
        *n += 1;
        (*n <= max_fields).then_some(())
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        any = true;
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => quoted = false,
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            ',' => {
                count(&mut fields)?;
                row.push(std::mem::take(&mut field));
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => {
                count(&mut fields)?;
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
                any = false;
            }
            _ => field.push(c),
        }
    }
    if any {
        count(&mut fields)?;
        row.push(field);
        rows.push(row);
    }
    Some(rows)
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn handles_quotes_and_line_endings() {
        let rows = parse("\u{feff}a,\"b,c\",\"say \"\"hi\"\"\"\r\n1,\"two\nlines\",3\n");
        assert_eq!(rows, vec![vec!["a", "b,c", "say \"hi\""], vec!["1", "two\nlines", "3"]]);
        assert_eq!(parse("x,y"), vec![vec!["x", "y"]]);
        assert_eq!(parse(",\n"), vec![vec!["", ""]]);
    }

    #[test]
    fn stops_at_the_field_limit() {
        assert_eq!(super::parse_limited("a,b\nc,d\n", 4).map(|r| r.len()), Some(2));
        assert_eq!(super::parse_limited("a,b\nc,d\ne\n", 4), None);
    }
}
