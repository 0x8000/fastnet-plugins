/// Validates bundled `icon.svg` files against embedded scripts, event handlers,
/// active HTML embedding elements, XML entities, and external resource fetches.
pub(crate) struct SvgIconValidator;

impl SvgIconValidator {
    pub(crate) fn validate(bytes: &[u8]) -> anyhow::Result<()> {
        if bytes.is_empty() {
            anyhow::bail!("plugin bundle icon.svg must not be empty");
        }
        if bytes.contains(&0) {
            anyhow::bail!("plugin bundle icon.svg must not contain NUL bytes");
        }
        let text = std::str::from_utf8(bytes).map_err(|error| {
            anyhow::anyhow!("plugin bundle icon.svg must be valid UTF-8: {error}")
        })?;

        // Matches valid SVG document prologues such as `<svg ...>` or
        // `<?xml version="1.0"?><svg ...>` with optional leading whitespace or XML comments.
        if !lazy_regex::regex_is_match!(
            r"(?is)^\s*(?:<\?xml\b[^>]*\?>\s*)?(?:<!--[\s\S]*?-->\s*)*<svg\b",
            text
        ) {
            anyhow::bail!("plugin bundle icon.svg must contain an <svg> root element");
        }

        // Matches forbidden active or XML-entity SVG/HTML elements such as `<script>`,
        // `<foreignObject>`, `<iframe>`, `<object>`, `<embed>`, `<applet>`, `<base>`,
        // `<meta>`, `<link>`, `<!DOCTYPE`, or `<!ENTITY`.
        if lazy_regex::regex_is_match!(
            r"(?i)<\s*(?:script|foreignobject|iframe|object|embed|applet|base|meta|link|!doctype|!entity)\b",
            text
        ) {
            anyhow::bail!(
                "plugin bundle icon.svg contains forbidden active or XML declaration tag"
            );
        }

        // Matches inline DOM event handler attributes such as `onload="..."`, `onclick = '...'`,
        // or `onmouseover=...` preceded by whitespace, slash, or quote delimiters.
        if lazy_regex::regex_is_match!(r#"(?i)(?:^|[\s/"'])on\w+\s*="#, text) {
            anyhow::bail!(
                "plugin bundle icon.svg contains forbidden inline event handler attribute"
            );
        }

        // Matches dangerous URI schemes such as `javascript:`, `vbscript:`, `data:`, or `file:`.
        if lazy_regex::regex_is_match!(r"(?i)\b(?:javascript|vbscript|data|file)\s*:", text) {
            anyhow::bail!("plugin bundle icon.svg contains forbidden URI scheme");
        }

        // Matches standard W3C SVG and XLink XML namespace declarations such as
        // `xmlns="http://www.w3.org/2000/svg"` or `xmlns:xlink='http://www.w3.org/1999/xlink'`
        // so they are exempted before scanning for external HTTP/HTTPS resource references.
        let without_standard_xmlns = lazy_regex::regex!(
            r#"(?i)\bxmlns(?::\w+)?\s*=\s*(?:"https?://www\.w3\.org/(?:2000/svg|1999/xlink)"|'https?://www\.w3\.org/(?:2000/svg|1999/xlink)')"#
        )
        .replace_all(text, "");

        // Matches external HTTP/HTTPS resource references, CSS `@import`, or protocol-relative
        // `href="//..."` / `src="//..."` URLs after removing standard W3C namespace declarations.
        if lazy_regex::regex_is_match!(
            r#"(?i)(?:\bhttps?://|@import\b|(?:href|src)\s*=\s*["']\s*//)"#,
            &without_standard_xmlns
        ) {
            anyhow::bail!(
                "plugin bundle icon.svg contains forbidden external HTTP/HTTPS resource reference"
            );
        }

        // Matches character-reference obfuscated URI attributes such as `href="&#106;avascript:..."`
        // or `src='&#x6a;avascript:...'`.
        if lazy_regex::regex_is_match!(
            r#"(?i)(?:href|src)\s*=\s*["'][^"']*&#"#,
            &without_standard_xmlns
        ) {
            anyhow::bail!(
                "plugin bundle icon.svg contains forbidden character-reference obfuscated URI"
            );
        }

        Ok(())
    }
}
