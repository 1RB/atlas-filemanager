use gpui::ColorExt as _;
use gpui::{
    AnyElement, ClickEvent, ElementId, InteractiveElement, IntoElement, MouseButton, ParentElement,
    RenderOnce, SharedString, StatefulInteractiveElement, StyleRefinement, Styled, div,
};

use crate::ActiveTheme as _;

/// A Link element like a `<a>` tag in HTML.
#[derive(IntoElement)]
pub struct Link {
    id: ElementId,
    style: StyleRefinement,
    href: Option<SharedString>,
    disabled: bool,
    on_click: Option<Box<dyn Fn(&ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static>>,
    children: Vec<AnyElement>,
}

impl Link {
    /// Create a new Link element.
    pub fn new(id: impl Into<ElementId>) -> Self {
        Self {
            id: id.into(),
            style: StyleRefinement::default(),
            href: None,
            on_click: None,
            disabled: false,
            children: Vec::new(),
        }
    }

    /// Set the href of the link.
    pub fn href(mut self, href: impl Into<SharedString>) -> Self {
        self.href = Some(href.into());
        self
    }

    /// Set the click handler of the link.
    ///
    /// If this set, the handler will be called when the link is clicked.
    /// Otherwise, the link will only open the href if set.
    pub fn on_click(
        mut self,
        handler: impl Fn(&ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
    ) -> Self {
        self.on_click = Some(Box::new(handler));
        self
    }

    /// Set the disabled state, default false.
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }
}

impl Styled for Link {
    fn style(&mut self) -> &mut gpui::StyleRefinement {
        &mut self.style
    }
}

impl ParentElement for Link {
    fn extend(&mut self, elements: impl IntoIterator<Item = gpui::AnyElement>) {
        self.children.extend(elements)
    }
}

impl RenderOnce for Link {
    fn render(self, _: &mut gpui::Window, cx: &mut gpui::App) -> impl IntoElement {
        let href = self.href.clone();
        let on_click = self.on_click;

        div()
            .id(self.id)
            .text_color(cx.theme().link)
            .text_decoration_1()
            .text_decoration_color(cx.theme().link)
            .hover(|this| {
                this.text_color(cx.theme().link.opacity(0.8))
                    .text_decoration_1()
            })
            .active(|this| {
                this.text_color(cx.theme().link.opacity(0.6))
                    .text_decoration_1()
            })
            .cursor_pointer()
            .refine_style(&self.style)
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .on_click({
                move |e, window, cx| {
                    if let Some(href) = &href {
                        if is_safe_external_url(href) {
                            cx.open_url(href);
                        } else {
                            tracing::warn!(url = %href, "blocked unsafe external link href");
                        }
                    }
                    if let Some(on_click) = &on_click {
                        on_click(e, window, cx);
                    }
                }
            })
            .children(self.children)
    }
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

/// Returns `true` if `raw` is a safe external URL (`http://`, `https://`, or `mailto:`)
/// suitable for passing to the platform URL handler.
pub(crate) fn is_safe_external_url(raw: &str) -> bool {
    if raw.is_empty()
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }

    if let Some(rest) = strip_prefix_ignore_ascii_case(raw, "https://")
        .or_else(|| strip_prefix_ignore_ascii_case(raw, "http://"))
    {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('\\') {
            return false;
        }
        let Some(&first) = authority.as_bytes().first() else {
            return false;
        };
        if matches!(first, b'/' | b'\\' | b'?' | b'#' | b'@') {
            return false;
        }
        let host_part = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let Some(&host_first) = host_part.as_bytes().first() else {
            return false;
        };
        if matches!(host_first, b'/' | b'\\' | b'?' | b'#' | b'@' | b':') {
            return false;
        }
        return true;
    }

    if let Some(rest) = strip_prefix_ignore_ascii_case(raw, "mailto:") {
        let Some(&first) = rest.as_bytes().first() else {
            return false;
        };
        return !matches!(first, b'/' | b'\\');
    }

    false
}

#[cfg(test)]
mod tests {
    use super::is_safe_external_url;

    #[test]
    fn allows_only_safe_external_urls() {
        assert!(is_safe_external_url("https://example.com/path"));
        assert!(is_safe_external_url("http://example.com"));
        assert!(is_safe_external_url("mailto:user@example.com"));

        for rejected in [
            "",
            "file:///C:/Windows/System32/calc.exe",
            "\\\\server\\share\\payload.exe",
            "C:\\Windows\\System32\\calc.exe",
            "calc.exe",
            "ms-msdt:/id",
            "javascript:alert(1)",
            "search-ms:query=test",
            "https://example.com\\evil",
            "https://example.com/a b",
            "mailto:/etc/passwd",
        ] {
            assert!(
                !is_safe_external_url(rejected),
                "should reject {rejected:?}"
            );
        }
    }
}
